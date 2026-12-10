"""Open the consolidated source of a finalized edition in the issuer's local ledger."""

import io
import json
from pathlib import Path
import sqlite3
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from build import canonical, digest
from consolidate import consolidate, source_descriptor, SOURCE_POLICY
from registry import verify_certificate
from notary_trust import local_public_key

LINK = "paper-presence-source-endorsement-v1"


def open_edition(state, certificate):
    state = Path(state).resolve()
    trust = json.loads((state / "trust.json").read_bytes())
    payload = certificate["payload"]
    with sqlite3.connect(
        (state / "registry.sqlite3").as_uri() + "?mode=ro", uri=True
    ) as db:
        row = db.execute(
            """SELECT w.entry, a.pdf, a.certificate, s.archive FROM works w
            JOIN allocations a ON a.work=w.id JOIN source_archives s ON s.work=w.id
            WHERE w.id=? AND w.state='finalized'""",
            (payload["work_id"],),
        ).fetchone()
        if row and json.loads(row[2]) != certificate and certificate["payload"].get("continuity"):
            linked = db.execute("SELECT pdf,certificate FROM linked_publications WHERE work=?", (payload["work_id"],)).fetchone()
            if linked:
                row = (row[0], *linked, row[3])
    if row is None or json.loads(row[2]) != certificate:
        raise ValueError("Edition not found in its original issuer ledger")
    entry, pdf, _, archive = row
    verify_certificate(certificate, pdf, trust, personal_key=local_public_key(state))
    if payload.get("build_profile") != "pdflatex-v1" or digest(archive) != payload.get(
        "source_archive_sha256"
    ):
        raise ValueError("Expected a signed LaTeX source archive")
    with ZipFile(io.BytesIO(archive)) as bundle:
        salt = bytes.fromhex(bundle.comment.decode())
        files = {
            name: bundle.read(name)
            for name in bundle.namelist()
            if name.lower().endswith(".tex")
        }
    source = consolidate(files, entry)
    desc = source_descriptor(salt, source)
    ref = {"certificate_sha256": digest(canonical(certificate))}
    if "judge_source" in payload:
        if payload["judge_source"] != desc:
            raise ValueError("Source differs from certificate")
    else:
        if payload.get("history") or payload.get("abstract_proofs"):
            raise ValueError("Historical import requires an independent first edition")
        # 0.6 signed the ZIP but did not sign the consolidated source digest.
        # Its original builder endorses the derivation using its recorded entry.
        key = json.loads((state / "authority.json").read_bytes())
        signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["signing_key"]))
        body = {
            "kind": LINK,
            "certificate_sha256": ref["certificate_sha256"],
            "judge_source": desc,
        }
        ref["endorsement"] = {
            "body": body,
            "signature": signer.sign(canonical(body)).hex(),
        }
    verify_reference(ref, certificate, trust)
    return source, salt, ref


def verify_reference(ref, certificate, trust):
    p = certificate["payload"]
    fingerprint = digest(canonical(certificate))
    if (
        p["registry_id"] != trust["registry_id"]
        or ref["certificate_sha256"] != fingerprint
        or p.get("kind") != "attendance-allocation-v1"
        or p.get("build_profile") != "pdflatex-v1"
    ):
        raise ValueError("Certificate or trusted issuer mismatch")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["public_key"]))
    key.verify(bytes.fromhex(certificate["signature"]), canonical(p))
    if "judge_source" in p:
        desc = p["judge_source"]
        if "endorsement" in ref:
            raise ValueError("Unexpected legacy endorsement")
    else:
        if p.get("history") or p.get("abstract_proofs"):
            raise ValueError("Expected an independent legacy edition")
        endorsement = ref["endorsement"]
        body = endorsement["body"]
        key.verify(bytes.fromhex(endorsement["signature"]), canonical(body))
        if body["kind"] != LINK or body["certificate_sha256"] != fingerprint:
            raise ValueError("Legacy endorsement belongs to another edition")
        desc = body["judge_source"]
    if desc["policy"] != SOURCE_POLICY or len(bytes.fromhex(desc["commitment"])) != 32:
        raise ValueError("Invalid consolidated-source commitment")
    return desc["commitment"]
