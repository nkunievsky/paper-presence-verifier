"""Prove or independently verify one provider comparison of two certified LaTeX editions."""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from continuity_source import open_edition, verify_reference
from http_response import redact
from notary import capture, local_witness, personal_notary_key
from protocol import HOST, REQUEST_POLICY, VERSION, encoded, escaped, request_bytes, unique_json
from toolchain import executable
from zk import check_tools, compute


def verify_session(receipt, trusted_key):
    body = receipt["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_key)).verify(
        bytes.fromhex(receipt["signature"]), encoded(body)
    )
    if (
        body["kind"] != VERSION
        or body["host"] != HOST[body["provider"]]
        or not re.fullmatch("[0-9a-f]{32}", body["attempt"])
    ):
        raise ValueError("Unsupported notarized session")


def finish(provider, model, key, editions, wire, private, receipt, trusted_key):
    verify_session(receipt, trusted_key)
    record = receipt["body"]
    (a, sa, refa), (b, sb, refb) = editions
    if record["provider"] != provider or wire != request_bytes(
        provider, model, record["attempt"], key, a, b
    ):
        raise ValueError("Captured request differs from the prescribed comparison")
    response = bytes.fromhex(private["response"])
    bl, br = [bytes.fromhex(private["blinders"][k]) for k in ("sent", "received")]
    for name, data, salt in (("sent", wire, bl), ("received", response, br)):
        if (
            len(salt) != 16
            or len(data) != record[name + "_bytes"]
            or hashlib.sha256(data + salt).hexdigest() != record[name]
        ):
            raise ValueError(
                "TLS transcript opening differs from the notary attestation"
            )
    public, _, returned = redact(provider, response)
    statement = {
        "policy": REQUEST_POLICY,
        "model": model,
        "returned_model": returned,
        "session": receipt,
        "editions": [refa, refb],
        "source_commitments": [
            hashlib.sha256(sa + a).hexdigest(),
            hashlib.sha256(sb + b).hexdigest(),
        ],
        "sizes": [len(key), len(a), len(b), len(escaped(a)), len(escaped(b))],
        "response_template": public.hex(),
    }
    statement["proof"] = compute(
        statement,
        {
            "sent": wire,
            "response": response,
            "salt_a": sa,
            "salt_b": sb,
            "first": a,
            "second": b,
            "sent_blind": bl,
            "recv_blind": br,
        },
    )
    return statement


def github_comparison(state, repo, provider, model, key, editions):
    from github_witness import capture_github
    first, second = (entry[0] for entry in editions)
    def wire_for(nonce):
        return request_bytes(provider, model, nonce, key, first, second)
    wire_for("0"*32)
    identity = ["github-actions", REQUEST_POLICY, repo, provider, model, *[entry[2] for entry in editions]]
    folder = state / "continuity-attempts" / hashlib.sha256(encoded(identity)).hexdigest()
    wire, private, receipt, signer, evidence = capture_github(state, folder, repo, provider, wire_for)
    statement = finish(provider, model, key, editions, wire, private, receipt, signer)
    statement["github_witness"] = evidence
    return statement


def verify(statement, certs, trusts, notary_key):
    if statement.get("policy") not in (VERSION, REQUEST_POLICY) or len(statement["editions"]) != 2:
        raise ValueError("Unexpected proof format")
    if "github_witness" in statement:
        if notary_key is not None: raise ValueError("Expected a key-pinned notary, received a GitHub witness")
        from github_witness import verify_evidence
        notary_key = verify_evidence(statement["github_witness"], statement["session"])
    elif notary_key is None: raise ValueError("Missing GitHub witness evidence")
    verify_session(statement["session"], notary_key)
    required = [
        verify_reference(ref, cert, trust)
        for ref, cert, trust in zip(statement["editions"], certs, trusts, strict=True)
    ]
    if statement["source_commitments"] != required:
        raise ValueError("Proof belongs to different certified sources")
    compute(statement)
    return {
        "same_project": True,
        "provider": statement["session"]["body"]["provider"],
        "requested_model": statement["model"],
        "returned_model": statement["returned_model"],
    }


def read(path):
    return unique_json(path.read_bytes())


def saved_session(args, editions, key):
    provider, model = args.provider, args.model
    first, second = editions[0][0], editions[1][0]
    # Validate sizes, credentials and encodings before starting a billable session.
    request_bytes(provider, model, "0" * 32, key, first, second)
    identity = [
        REQUEST_POLICY,
        provider,
        model,
        args.notary_key,
        *[item[2].get("certificate_sha256") or hashlib.sha256(encoded(item[2])).hexdigest() for item in editions],
    ]
    folder = (
        args.states[1]
        / "continuity-attempts"
        / hashlib.sha256(encoded(identity)).hexdigest()
    )
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    saved = folder / "session.json"
    if saved.exists():
        checkpoint = read(saved)
        receipt = checkpoint["receipt"]
        wire = request_bytes(
            provider, model, receipt["body"]["attempt"], key, first, second
        )
        return wire, checkpoint["private"], receipt
    if not shutil.which(executable("paper-presence-tls", "PAPER_PRESENCE_TLS")):
        raise ValueError("Install paper-presence-tls before requesting a comparison")
    marker = folder / "started"

    def begin():
        try:
            marker.touch(mode=0o600, exist_ok=False)
        except FileExistsError as error:
            raise ValueError(
                f"Earlier attempt has no saved transcript. Check the notary session before explicitly retrying. Attempt record: {marker}"
            ) from error

    if getattr(args, "local_notary", False):
        witness = local_witness(args.states[1] / "continuity-notary.key", args.notary_key)
    else:
        host, port = args.notary.rsplit(":", 1)
        witness = nullcontext((host, int(port)))
    with witness as address:
        wire, private, receipt = capture(
            provider, model, key, first, second, address, args.notary_key, begin
        )
    verify_session(receipt, args.notary_key)
    staged = folder / "session.partial"
    with staged.open("xb") as f:
        f.write(encoded({"private": private, "receipt": receipt}))
        f.flush()
        os.fsync(f.fileno())
    staged.replace(saved)
    return wire, private, receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    prove = sub.add_parser("prove")
    prove.add_argument(
        "--states", type=Path, nargs=2, required=True, metavar=("PREVIOUS", "CURRENT")
    )
    prove.add_argument("--provider", choices=HOST, required=True)
    prove.add_argument("--model", required=True)
    credential = prove.add_mutually_exclusive_group(required=True)
    credential.add_argument("--api-key-file", type=Path)
    credential.add_argument("--api-key-stdin", action="store_true")
    witness = prove.add_mutually_exclusive_group(required=True)
    witness.add_argument("--local-notary", action="store_true", help="Use a witness on this computer for a personal test")
    witness.add_argument("--github-repository", help="Researcher-owned witness launcher repository")
    witness.add_argument("--notary-key", help="Trusted independent witness public key in hex")
    prove.add_argument(
        "--notary",
        default="127.0.0.1:7047",
        help="Private witness host:port or SSH tunnel",
    )
    check = sub.add_parser("verify")
    verify_mode = check.add_mutually_exclusive_group(required=True)
    verify_mode.add_argument("--github-witness", action="store_true")
    verify_mode.add_argument("--notary-key", help="Trusted witness public key in hex")
    check.add_argument(
        "--issuer-trust",
        type=Path,
        nargs=2,
        required=True,
        metavar=("PREVIOUS", "CURRENT"),
    )
    for parser in (prove, check):
        parser.add_argument(
            "--certificates",
            type=Path,
            nargs=2,
            required=True,
            metavar=("PREVIOUS", "CURRENT"),
        )
        parser.add_argument("--attachment", type=Path, required=True)
    args = p.parse_args()
    certs = list(map(read, args.certificates))
    if args.action == "verify":
        print(
            json.dumps(
                verify(
                    read(args.attachment),
                    certs,
                    list(map(read, args.issuer_trust)),
                    args.notary_key,
                )
            )
        )
        return
    if args.attachment.exists():
        raise ValueError("Attachment already exists")
    if certs[0] == certs[1] or certs[0]["payload"]["finalized_at"] > certs[1]["payload"]["finalized_at"]:
        raise ValueError("Choose two distinct certificates in chronological order")
    check_tools()
    editions = [open_edition(state, cert) for state, cert in zip(args.states, certs)]
    key = (sys.stdin.buffer.read(65537) if args.api_key_stdin else args.api_key_file.read_bytes()).strip()
    if args.local_notary:
        _, args.notary_key = personal_notary_key(args.states[1])
    if args.github_repository:
        statement = github_comparison(args.states[1], args.github_repository, args.provider, args.model, key, editions)
    else:
        wire, private, receipt = saved_session(args, editions, key)
        statement = finish(args.provider, args.model, key, editions, wire, private, receipt, args.notary_key)
    with tempfile.NamedTemporaryFile(dir=args.attachment.parent) as file:
        file.write(encoded(statement))
        file.flush()
        os.link(file.name, args.attachment)
    print(
        json.dumps(
            {
                "attachment": str(args.attachment),
                "returned_model": statement["returned_model"],
            }
        )
    )


if __name__ == "__main__":
    main()
