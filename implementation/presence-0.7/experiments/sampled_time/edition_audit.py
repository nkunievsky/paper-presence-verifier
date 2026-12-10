"""Issue and check the optional signed sampled-time certificate for a finalized edition."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import tempfile

import work_audit as w
import delay_puzzle
from build import canonical, digest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import merkle_time
import receipt_time
from scoped_time import marker
from swell_proof import run, tool, DATA

KIND = "paper-presence-sampled-time-certificate-v2"
STATEMENT = "Audit puzzle solved."


def edition_claim(cert, issuer, root):
    p = cert["payload"]
    if (
        p["kind"] != "attendance-allocation-v1"
        or p.get("scoped_time", {}).get("policy") not in (merkle_time.POLICY, merkle_time.SAMPLED_POLICY)
        or len(p["nullifiers"]) != p["credited_seconds"]
        or not p["credited_seconds"]
    ):
        raise ValueError(
            "This audit requires a finalized private Merkle-time edition with local credited seconds."
        )
    return dict(
        allocation_id=p["allocation_id"],
        work_id=p["work_id"],
        issuer=issuer,
        credential=p["scoped_time"]["credential"],
        pdf_sha256=p["pdf_sha256"],
        markers=p["nullifiers"],
        root=root,
    )


def signed_message(cert, root, audit):
    # Sign the full evidence via fixed-size digests without duplicating the underlying certificate.
    return canonical(
        [KIND, STATEMENT, digest(canonical(cert)), root, digest(canonical(audit))]
    )


def check_envelope(envelope, trust):
    """Verify the added evidence. The caller must also verify the enclosed edition and PDF normally."""
    if (
        not isinstance(envelope, dict)
        or set(envelope)
        != {"kind", "certificate", "root", "audit", "signature", "statement"}
        or envelope["kind"] != KIND
        or envelope["statement"] != STATEMENT
    ):
        raise ValueError("Missing or malformed sampled-time certificate")
    cert, root, audit = (envelope[k] for k in ("certificate", "root", "audit"))
    if cert["payload"]["registry_id"] != trust["registry_id"]:
        raise ValueError("Unexpected sampled-time issuer")
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["public_key"]))
        pub.verify(
            bytes.fromhex(envelope["signature"]), signed_message(cert, root, audit)
        )
        pub.verify(bytes.fromhex(cert["signature"]), canonical(cert["payload"]))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("Invalid sampled-time or edition signature") from exc
    claim = edition_claim(cert, trust["public_key"], root)
    pinned = trust.get("scoped_credentials", {}).get(trust["public_key"])
    if pinned is not None and pinned != claim["credential"]:
        raise ValueError("Unexpected recording credential")
    return len(w.verify_audit(claim, audit))


def h(data):
    return hashlib.sha256(data).digest()


def tree(nodes, prefix):
    levels = [nodes]
    while len(nodes) > 1:
        nodes = [
            h(prefix + left + right)
            for left, right in zip(nodes[::2], nodes[1::2], strict=True)
        ]
        levels.append(nodes)
    return levels


def path_at(levels, index):
    return [nodes[(index >> level) ^ 1] for level, nodes in enumerate(levels[:-1])]


def recording(db, cert, key, issuer):
    payload = cert["payload"]
    def records():
        for row in db.execute(
            "SELECT * FROM second_checkpoints WHERE work=? AND error IS NULL", (payload["work_id"],)
        ):
            entry = json.loads(row["entry"])
            offsets = [r[0] - 60 * entry["minute"] for r in db.execute(
                "SELECT epoch FROM scoped_observations WHERE checkpoint=? ORDER BY epoch", (row["id"],))]
            if not offsets:
                raise ValueError("Empty recording checkpoint")
            prepared = receipt_time.prepare(entry, offsets[-1], row["authority"], row["query"], row["response"])
            yield entry, offsets, prepared

    return recording_tree(payload, key, issuer, records())


def recording_tree(payload, key, issuer, records):
    """Prepare the allocation and checkpoint paths; all recording times stay private."""
    members = {}
    for entry, offsets, prepared in records:
        if (entry["policy"] != merkle_time.CHECKPOINT or entry["issuer"] != issuer or
                entry["work"] != payload["work_id"] or entry["credential"] != payload["scoped_time"]["credential"]):
            raise ValueError("Unsupported or inconsistent recording checkpoint")
        if not offsets or offsets != sorted(set(offsets)) or not 0 <= offsets[0] <= offsets[-1] < 60:
            raise ValueError("Invalid checkpoint offsets")
        if prepared is None:
            raise ValueError("The sampled circuit requires the fixed Open TSA receipt profile.")
        attestation, private = prepared
        tags = {
            offset: bytes.fromhex(marker(key, 60 * entry["minute"] + offset)) for offset in offsets
        }
        capture = bytes.fromhex(entry["recording_commitment"])
        levels = tree(
            [
                h(b"\3" + tags[i]) if i in tags else h(b"\4" + capture + bytes([i]))
                for i in range(64)
            ],
            b"\5",
        )
        if levels[-1][0].hex() != entry["markers_sha256"]:
            raise ValueError("Private records differ from the timestamped checkpoint")
        ck = bytes(private["checkpoint"])
        for offset, tag in tags.items():
            if tag.hex() in members:
                raise ValueError("Repeated recording marker")
            members[tag.hex()] = (
                h(b"\0" + tag + ck),
                offset,
                levels,
                attestation,
                private,
                capture,
            )
    markers = payload["nullifiers"]
    if set(markers) != members.keys() or not markers:
        raise ValueError("Checkpoint coverage differs from the edition")
    leaves = [members[tag][0] for tag in markers]
    padded = leaves + [h(b"pp/work-audit/padding/v1")] * (
        (1 << (len(leaves) - 1).bit_length()) - len(leaves)
    )
    return members, tree(padded, b"\1")


def prover(folder, claim, key, members, outer):
    (folder / "src").mkdir()
    (folder / "Nargo.toml").write_text(
        '[package]\nname="sample"\ntype="bin"\nauthors=[]\n'
    )
    (folder / "src/main.nr").write_bytes((w.KEY_DIR / "main.nr").read_bytes())
    nargo, bb = tool("nargo"), tool("bb")
    tools = Path(
        os.environ.get("PAPER_PRESENCE_TOOLS", DATA.parents[1] / ".continuity-tools")
    )
    crs = Path(os.environ.get("BB_CRS_PATH", tools / "crs"))
    if not crs.is_dir() and (DATA / "crs").is_dir():
        crs = folder / "crs"
        crs.mkdir()
        for file in (DATA / "crs").glob("*.dat"):
            (crs / file.name).symlink_to(file)
    if not crs.is_dir() or digest((w.KEY_DIR / "vk.key").read_bytes()) != w.VK:
        raise ValueError(
            "Missing proof parameters or incorrect sampled-time verification key"
        )
    run([nargo, "compile"], folder)

    def prove(position):
        tag = claim["markers"][position]
        leaf, offset, levels, item, private, capture = members[tag]
        inputs = dict(
            credential=list(bytes.fromhex(claim["credential"])),
            issuer=list(bytes.fromhex(claim["issuer"])),
            work=list(claim["work_id"].encode()),
            markers=[list(bytes.fromhex(tag))],
            signed_digest=list(bytes.fromhex(item["signed_digest"])),
            leaves=[list(leaf)],
            key=list(key),
            offsets=[offset],
            recording=list(capture),
            inner_paths=[[list(v) for v in path_at(levels, offset)]],
        )
        inputs.update(
            {
                k: private[k]
                for k in ("minute", "serial", "date", "nonce", "signing_time")
            }
        )
        (folder / "Prover.toml").write_text(
            "\n".join(f"{k} = {json.dumps(v)}" for k, v in inputs.items())
        )
        run([nargo, "execute", "sample"], folder)
        run(
            [
                bb,
                "prove",
                "-t",
                "evm",
                "-c",
                str(crs),
                "-k",
                str(w.KEY_DIR / "vk.key"),
                "-b",
                "target/sample.json",
                "-w",
                "target/sample.gz",
                "-o",
                ".",
            ],
            folder,
        )
        return dict(
            position=position,
            leaf=leaf.hex(),
            path=[v.hex() for v in path_at(outer, position)],
            signed_digest=item["signed_digest"],
            signature=item["signature"],
            proof=base64.b64encode((folder / "proof").read_bytes()).decode("ascii"),
        )

    return prove


def write_json(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(canonical(value))
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp.close()
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def prove_draw(state, claim, key, members, outer):
    challenge = w.commitment(claim)
    cache = state / "sampled-time-puzzles"
    cache.mkdir(mode=0o700, exist_ok=True)
    puzzle_file = cache / (challenge.hex() + ".json")
    with tempfile.TemporaryDirectory(prefix="sampled-time-") as temp:
        prove = prover(Path(temp), claim, key, members, outer)
        try:
            puzzle = json.loads(puzzle_file.read_bytes())
            delay_puzzle.checked_seed(challenge, puzzle)
        except (FileNotFoundError, ValueError):
            puzzle = None
        if puzzle is None:
            puzzle = delay_puzzle.solve(challenge)
            delay_puzzle.checked_seed(challenge, puzzle)
            write_json(puzzle_file, puzzle)
        return w.build_audit(claim, prove, puzzle=puzzle)


def issue(state, cert, destination):
    """Read a finalized recording in a snapshot, and leave the recording ledger untouched."""
    payload = cert["payload"]
    if payload.get("scoped_time", {}).get("policy") == merkle_time.SAMPLED_POLICY:
        raise ValueError("The sampled time audit is already included in this edition's certificate.json.")
    keys = json.loads((state / "authority.json").read_bytes())
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["signing_key"]))
    issuer = signer.public_key().public_bytes_raw().hex()
    signer.public_key().verify(bytes.fromhex(cert["signature"]), canonical(payload))
    if keys["registry_id"] != payload["registry_id"]:
        raise ValueError("Edition belongs to a different registry")
    key = bytes.fromhex(keys["nullifier_key"])
    if edition_claim(cert, issuer, "00" * 32)["credential"] != digest(b"\1" + key):
        raise ValueError("The private recording credential differs from the edition")
    with closing(
        sqlite3.connect(
            (state / "registry.sqlite3").resolve().as_uri() + "?mode=ro", uri=True
        )
    ) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        # Linked editions retain the original allocation row and have a separate signed PDF.
        for table in ("allocations", "linked_publications"):
            saved = db.execute(
                f"SELECT certificate FROM {table} WHERE work=?", (payload["work_id"],)
            ).fetchone()
            if saved and json.loads(saved[0]) == cert:
                break
        else:
            raise ValueError(
                "Expected a finalized edition from this recording registry"
            )
        members, outer = recording(db, cert, key, issuer)
    root = outer[-1][0].hex()
    claim = edition_claim(cert, issuer, root)
    trust = {"registry_id": keys["registry_id"], "public_key": issuer}
    if destination.exists():
        previous = json.loads(destination.read_bytes())
        if (
            not isinstance(previous, dict)
            or previous.get("kind") != KIND
            or previous.get("root") != root
            or previous.get("certificate") != cert
        ):
            raise ValueError(
                "The sampled audit output already exists for different content. Choose another path."
            )
        count = check_envelope(previous, trust)
        return {
            "puzzle": "verified",
            "sampled_seconds": count,
            "credited_seconds": len(claim["markers"]),
        }
    audit = prove_draw(state, claim, key, members, outer)
    envelope = dict(
        kind=KIND,
        statement=STATEMENT,
        certificate=cert,
        root=root,
        audit=audit,
        signature=signer.sign(signed_message(cert, root, audit)).hex(),
    )
    count = check_envelope(envelope, trust)
    write_json(destination, envelope)
    return {
        "puzzle": "verified",
        "sampled_seconds": count,
        "credited_seconds": len(claim["markers"]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("certificate", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.resolve() == args.certificate.resolve():
        parser.error("Select a separate output file for the audited certificate")
    print(
        json.dumps(
            issue(
                args.state_dir, json.loads(args.certificate.read_bytes()), args.output
            )
        )
    )
