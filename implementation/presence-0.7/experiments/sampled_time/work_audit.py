"""Offline experimental verifier for a deterministic, costly audit draw and private second openings."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

import delay_puzzle
from sample_plan import sample_size, sampled_positions

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "backend"))
from receipt_time import PUBLIC_KEY
from swell_proof import execute
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils

POLICY = delay_puzzle.POLICY
LEGACY_POLICY = "pp-sampled-time-scrypt1024-1pct-20-attempts-v1"
LEGACY_ATTEMPTS = 20
ROUNDS = 1024
VK = "9c5c5d645e1faaabf1ea4f7634a6260fc01fbc5347d2650a1c86c40d3f69e62b"
KEY_DIR = HERE / "work_audit_key"
HEX = re.compile(r"[0-9a-f]{64}")
CLAIM_FIELDS = {"allocation_id", "issuer", "credential", "work_id", "pdf_sha256", "root", "markers"}


def digest_value(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ValueError("Expected a canonical SHA-256 digest")
    return bytes.fromhex(value)


def commitment(claim, policy=POLICY):
    if not isinstance(claim, dict) or set(claim) != CLAIM_FIELDS:
        raise ValueError("Invalid audit claim")
    if not isinstance(claim["work_id"], str) or not re.fullmatch("[A-Za-z0-9_-]{36}", claim["work_id"]):
        raise ValueError("This sample circuit requires a 36-byte work ID")
    if not isinstance(claim["allocation_id"], str) or not re.fullmatch(
        "[A-Za-z0-9_-]{1,128}", claim["allocation_id"]
    ):
        raise ValueError("Invalid allocation ID")
    for field in ("issuer", "credential", "pdf_sha256", "root"):
        digest_value(claim[field])
    markers = claim["markers"]
    if not isinstance(markers, list) or not 1 <= len(markers) < 2**64:
        raise ValueError("Expected a nonempty marker list")
    sequence = hashlib.sha256()
    previous = ""
    for marker in markers:
        sequence.update(digest_value(marker))
        if marker <= previous:
            raise ValueError("Unordered or duplicate allocated second")
        previous = marker
    header = {key: claim[key] for key in CLAIM_FIELDS - {"markers"}}
    header.update(policy=policy, count=len(markers), markers_sha256=sequence.hexdigest())
    return hashlib.sha256(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).digest()


def legacy_draw_seed(claim_digest):
    """One result per statement. No author nonce, clock, local secret or beacon."""
    if type(claim_digest) is not bytes or len(claim_digest) != 32:
        raise ValueError("Invalid claim digest")
    salt = b"Paper Presence/work draw/v1\0" + claim_digest
    state = claim_digest
    for _ in range(ROUNDS):
        state = hashlib.scrypt(state, salt=salt, n=2**14, r=8, p=1, dklen=32)
    return state


def check_opening(claim, position, opening):
    """Link the Noir public marker and leaf to the challenged position in the pre-work claim."""
    if not isinstance(opening, dict) or set(opening) != {
        "position",
        "leaf",
        "path",
        "signed_digest",
        "signature",
        "proof",
    }:
        raise ValueError("Invalid sample opening")
    if type(opening["position"]) is not int or opening["position"] != position:
        raise ValueError("Unexpected sampled position")
    depth = (len(claim["markers"]) - 1).bit_length()
    path = opening["path"]
    if not isinstance(path, list) or len(path) != depth:
        raise ValueError("Invalid allocation path length")
    leaf = digest_value(opening["leaf"])
    node = leaf
    for level, sibling in enumerate(path):
        sibling = digest_value(sibling)
        pair = sibling + node if (position >> level) & 1 else node + sibling
        node = hashlib.sha256(b"\x01" + pair).digest()
    if node.hex() != claim["root"]:
        raise ValueError("Opening differs from the committed allocation root")
    signed = digest_value(opening["signed_digest"])
    if not isinstance(opening["signature"], str) or len(opening["signature"]) != 684:
        raise ValueError("Invalid timestamp signature length")
    try:
        PUBLIC_KEY.verify(
            base64.b64decode(opening["signature"], validate=True),
            signed,
            padding.PKCS1v15(),
            utils.Prehashed(hashes.SHA256()),
        )
    except InvalidSignature as ex:
        raise ValueError("Invalid timestamp signature") from ex
    if not isinstance(opening["proof"], str) or not 0 < len(opening["proof"]) <= 87384:
        raise ValueError("Invalid Noir proof length")
    fields = (
        bytes.fromhex(claim["credential"] + claim["issuer"])
        + claim["work_id"].encode("ascii")
        + bytes.fromhex(claim["markers"][position])
        + signed
        + leaf
    )
    execute({"fields": list(fields)}, {"proof": opening["proof"]}, circuit_data=KEY_DIR, vk_hash=VK)


def build_audit(claim, prove_opening, *, puzzle=None):
    """A saved receipt can resume exactly the same allocation without a new draw."""
    expected = commitment(claim)
    if puzzle is None:
        puzzle = delay_puzzle.solve(expected)
    seed = delay_puzzle.checked_seed(expected, puzzle)
    return {
        "policy": POLICY,
        "claim": expected.hex(),
        "puzzle": puzzle,
        "openings": [prove_opening(i) for i in sampled_positions(len(claim["markers"]), seed)],
    }


def verify_audit(claim, audit):
    expected = commitment(claim)
    if (not isinstance(audit, dict) or set(audit) != {"policy", "claim", "puzzle", "openings"}
            or audit["policy"] != POLICY or audit["claim"] != expected.hex()):
        raise ValueError("Wrong work policy or allocation commitment")
    count = len(claim["markers"])
    if not isinstance(audit["openings"], list) or len(audit["openings"]) != sample_size(count):
        raise ValueError("Incomplete audit")
    seed = delay_puzzle.checked_seed(expected, audit["puzzle"])
    positions = sampled_positions(count, seed)
    for position, opening in zip(positions, audit["openings"], strict=True):
        check_opening(claim, position, opening)
    return positions


def verify_legacy_audit(claim, audit):
    """The enclosing certificate must authenticate claim independently of the submitted audit."""
    expected = commitment(claim, LEGACY_POLICY)
    count = len(claim["markers"])
    if (
        not isinstance(audit, dict)
        or set(audit) != {"policy", "claim", "work_output", "openings"}
        or audit["policy"] != LEGACY_POLICY
        or audit["claim"] != expected.hex()
    ):
        raise ValueError("Wrong work policy or allocation commitment")
    openings = audit["openings"]
    if not isinstance(openings, list) or len(openings) != sample_size(count, attempt_budget=LEGACY_ATTEMPTS):
        raise ValueError("Incomplete audit")
    submitted_seed = digest_value(audit["work_output"])
    if submitted_seed != legacy_draw_seed(expected):
        raise ValueError("Incorrect proof-of-work output")
    positions = sampled_positions(count, submitted_seed, attempt_budget=LEGACY_ATTEMPTS)
    for position, opening in zip(positions, openings, strict=True):
        check_opening(claim, position, opening)
    return positions


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "claim", type=Path, help="Expected allocation fields, obtained from the enclosing certificate"
    )
    parser.add_argument("audit", type=Path, help="Submitted experimental work audit")
    parser.add_argument("--legacy-v1", action="store_true", help="Explicitly verify an archived scrypt audit")
    args = parser.parse_args()
    verifier = verify_legacy_audit if args.legacy_v1 else verify_audit
    checked = verifier(json.loads(args.claim.read_bytes()), json.loads(args.audit.read_bytes()))
    print(f"Audit puzzle verified. Verified {len(checked)} sampled timestamp openings for the supplied allocation.")
