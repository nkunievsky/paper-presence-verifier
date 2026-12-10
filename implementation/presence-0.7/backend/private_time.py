"""Private RFC 3161 receipts and credential-scoped seconds. Only the journal digest is public."""
import base64
import hashlib
import os
import platform
import re
import shutil
import secrets
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

from asn1crypto import tsp
from build import canonical, digest
import merkle_time
import receipt_time
from map_audit import node_path, prover_path

ROOT = Path(__file__).resolve().parents[1]
POLICY = "private-utc-seconds-risc0-v1"
DOMAIN = b"paper-presence/private-time/risc0/v1"
ORDER = b"paper-presence/private-order/v1"
LOCK = threading.Lock()
PUBLIC_PROOF_BYTES = 384 * 1024


def word(x):
    return struct.pack(">I", x)


def sized(b):
    return word(len(b)) + b


def scope(body, policy=POLICY):
    if body.get("kind") == "paper-contribution-v1":
        return digest(canonical([policy, body["issuer"]["registry_id"], body["work_id"],
                                 "team-contribution-v1", body["paper"], body["sequence"]]))
    return digest(canonical([policy, body["registry_id"], body["work_id"], body["allocation_id"], body["pdf_sha256"]]))


def activity_spans(body):
    runs = body.get("engagement", {}).get("runs", [])
    out = bytearray(word(len(runs)))
    for run in runs:
        pos, length = run[:2]
        if len(run) == 3:
            length *= 30
        elif len(run) != 2:
            raise ValueError("Malformed activity run")
        if type(pos) is not int or type(length) is not int or pos < 0 or not 0 < length <= body["credited_seconds"] - pos:
            raise ValueError("Invalid private activity coverage")
        out.extend(word(pos) + word(length))
    return out


def public_journal(body, issuer):
    report = body["scoped_time"]
    sampled = report.get("policy") == merkle_time.SAMPLED_POLICY
    merkle = report.get("policy") in (merkle_time.POLICY, merkle_time.SAMPLED_POLICY)
    fields = {"policy", "credential", "order_commitment", "proof"}
    if sampled: fields.update(("links_digest","root","audit","statement"))
    elif merkle: fields.add("receipts")
    if set(report) != fields or report["policy"] not in (POLICY, merkle_time.POLICY, merkle_time.SAMPLED_POLICY):
        raise ValueError("Invalid private time evidence")
    if body.get("kind") == "attendance-allocation-v1" and (body.get("finalized_at_precision") != "utc-day"
            or type(body.get("finalized_at")) is not int or body["finalized_at"] % 86400 != 86399):
        raise ValueError("Private allocations report finalization at UTC day precision")
    tags = body["nullifiers"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", body["work_id"]) or not 1 <= len(tags) <= 800000:
        raise ValueError("Invalid private allocation size or identifier")
    if "camera_audit" in body or body.get("sampled_activity", {}).get("samples"):
        raise ValueError("A private allocation contains time-disclosing audit evidence")
    if type(body["credited_seconds"]) is not int or len(tags) != body["credited_seconds"] or tags != sorted(set(tags)):
        raise ValueError("Invalid private time marker list")
    hashes = [issuer, report["credential"], report["order_commitment"], *tags]
    if any(not isinstance(x, str) or len(x) != 64 or bytes.fromhex(x).hex() != x for x in hashes):
        raise ValueError("Invalid private time digest")
    prefix=DOMAIN
    if merkle:
        if sampled:
            if body.get("kind") != "attendance-allocation-v1" or not re.fullmatch("[0-9a-f]{64}", report["links_digest"]):
                raise ValueError("Invalid sampled allocation")
            links_hash = bytes.fromhex(report["links_digest"])
        else:
            links = receipt_time.ordered_links(report["receipts"], len(tags))
            links_hash = hashlib.sha256(b"".join(map(bytes.fromhex,links))).digest()
        prefix=b"paper-presence/private-time/merkle/v2"+links_hash
    return digest(prefix + bytes.fromhex(report["credential"] + issuer) + sized(body["work_id"].encode()) +
                  bytes.fromhex(scope(body,report["policy"])) + word(len(tags)) + hashlib.sha256(canonical(tags)).digest() +
                  bytes.fromhex(report["order_commitment"]) + hashlib.sha256(activity_spans(body)).digest())


SIGNERS = {
    "freetsa": "32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc",
    "opentsa": "cda5253f30385ce0f7067d2fb51a1726c3db5f73a02a0eede24ce868cd9497d4",
}

def check_signer(response, authority):
    signed = tsp.TimeStampResp.load(response)["time_stamp_token"]["content"]
    sid = signed["signer_infos"][0]["sid"].chosen
    for item in signed["certificates"]:
        if item.name == "certificate":
            cert = item.chosen
            if (cert.sha256.hex() == SIGNERS[authority] and cert.serial_number == sid["serial_number"].native
                    and cert.issuer == sid["issuer"]):
                return
    raise ValueError("Timestamp signer is outside the private proof profile")


def token_witness(query, response):
    q = tsp.TimeStampReq.load(query)
    token = tsp.TimeStampResp.load(response)["time_stamp_token"]["content"]
    signer = token["signer_infos"][0]
    return b"".join(map(sized, (q["nonce"].contents, token["encap_content_info"]["content"].parsed.dump(),
                                signer["signed_attrs"].untag().dump(), signer["signature"].native)))


def assemble(body, issuer, key, checkpoints, receipts=None, *, sampled_links=None):
    merkle=receipts is not None or sampled_links is not None
    policy=merkle_time.SAMPLED_POLICY if sampled_links is not None else merkle_time.POLICY if merkle else POLICY
    blind = secrets.token_bytes(32)
    chronological = body["nullifiers"]
    if not 1 <= len(chronological) <= 800000:
        raise ValueError("The private recording proof supports 1 to 800,000 seconds per edition.")
    order = digest(ORDER + blind + b"".join(bytes.fromhex(t) for t in chronological))
    private = bytearray(key + bytes.fromhex(issuer) + sized(body["work_id"].encode()) +
                        bytes.fromhex(scope(body, policy)) + blind + word(len(chronological)))
    if sampled_links is not None:
        external_links = set(sampled_links)
        if len(external_links) != len(checkpoints):
            raise ValueError("Sampled allocation requires distinct checkpoint bindings")
    elif merkle:
        receipts = sorted(receipts, key=lambda g: receipt_time.members(g)[0]["link"])
        external_links = set(receipt_time.ordered_links(receipts, len(chronological)))
    for entry, offsets, authority, query, response in checkpoints:
        scheme = {"freetsa": 0, "opentsa": 1}[authority]
        legacy = entry["policy"] == "utc-second-sha256-freetsa-honk-v1"
        tree=entry["policy"]==merkle_time.CHECKPOINT
        if tree and not merkle: raise ValueError("Merkle recording needs the exhaustive v2 reader")
        private.extend(bytes([scheme, 2 if tree else int(legacy)]))
        private.extend(word(entry["minute"]) + bytes.fromhex(entry["recording_commitment"]) + sized(bytes(offsets)))
        if merkle:
            external=receipt_time.binding(entry,offsets[-1])[1] in external_links
            private.append(int(external))
            if external: continue
        private.extend(token_witness(query, response))
    body["nullifiers"] = sorted(chronological)
    body["scoped_time"] = dict(policy=policy, credential=digest(b"\x01" + key), order_commitment=order, proof="")
    if sampled_links is not None:
        body["scoped_time"]["links_digest"] = digest(b"".join(bytes.fromhex(link) for link in sorted(external_links)))
    elif merkle: body["scoped_time"]["receipts"]=receipts
    private.extend(activity_spans(body))
    return sized(private)


def verify(body, issuer, pinned=None):
    report = body["scoped_time"]
    if pinned is not None and report["credential"] != pinned:
        raise ValueError("Unexpected private recording credential")
    journal = public_journal(body, issuer)
    encoded = report["proof"]
    if not isinstance(encoded,str) or len(encoded) != 4*((PUBLIC_PROOF_BYTES+2)//3):
        raise ValueError("Invalid private time proof size")
    raw = base64.b64decode(encoded,validate=True)
    if len(raw) != PUBLIC_PROOF_BYTES:
        raise ValueError("Invalid private proof envelope")
    merkle=report["policy"] in (merkle_time.POLICY, merkle_time.SAMPLED_POLICY)
    if report["policy"] == merkle_time.SAMPLED_POLICY:
        from sampled_allocation import check
        check(body, issuer)
    elif merkle:
        for item in report["receipts"]: receipt_time.verify_group(item)
    checked = subprocess.run([node_path(), ROOT/"private_time/verify.mjs", journal, "merkle" if merkle else "original"], input=raw,
                             capture_output=True, timeout=120, env={**os.environ,"ELECTRON_RUN_AS_NODE":"1"})
    if checked.returncode:
        raise ValueError("Invalid private timestamp or nullifier proof")
    return len(body["nullifiers"])


def driver_path():
    binary = "private-time-prover.exe" if os.name == "nt" else "private-time-prover"
    path = Path(os.environ.get("PAPER_PRESENCE_TOOLS", ROOT / ".continuity-tools")) / "bin" / binary
    if path.is_file() and os.access(path, os.X_OK):
        return path
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        packaged = ROOT / "private_time/bin/private-time-prover"
        if os.access(packaged, os.X_OK):
            return packaged
    path = shutil.which(binary)
    if not path:
        raise ValueError("Install the matching private-time-prover from private_time/driver for this platform.")
    return path


def prove(body, issuer, witness):
    with LOCK, tempfile.TemporaryDirectory(prefix="private-time-") as temp:
        output = Path(temp)/"receipt"
        result = subprocess.run([driver_path(),prover_path(),ROOT/"private_time"/("merkle-allocation.bin" if body["scoped_time"]["policy"] in (merkle_time.POLICY,merkle_time.SAMPLED_POLICY) else "allocation.bin"),output],
                                input=witness,capture_output=True,env={**os.environ,"RISC0_DEV_MODE":"0",
                                "RISC0_PROVER":"local"})
        if result.returncode or not output.is_file() or not 0 < output.stat().st_size <= PUBLIC_PROOF_BYTES - 4:
            raise ValueError("Private timestamp proof generation failed. Recorded evidence is retained.")
        envelope = sized(output.read_bytes()).ljust(PUBLIC_PROOF_BYTES, b"\0")
        body["scoped_time"]["proof"] = base64.b64encode(envelope).decode()
        verify(body,issuer)
