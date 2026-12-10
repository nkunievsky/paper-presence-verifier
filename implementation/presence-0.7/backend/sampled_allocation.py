"""Bind the fixed sampled-time audit directly into the signed allocation."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/sampled_time"))
import edition_audit


def attach(body, issuer, key, state, records):
    report = body["scoped_time"]
    certificate = {"payload": body}
    members, tree = edition_audit.recording_tree(body, key, issuer, records)
    report["root"] = tree[-1][0].hex()
    claim = edition_audit.edition_claim(certificate, issuer, report["root"])
    report["audit"] = edition_audit.prove_draw(state, claim, key, members, tree)
    report["statement"] = edition_audit.STATEMENT


def check(body, issuer):
    report = body["scoped_time"]
    if report["statement"] != edition_audit.STATEMENT:
        raise ValueError("Missing sampled-time puzzle statement")
    claim = edition_audit.edition_claim({"payload": body}, issuer, report["root"])
    return len(edition_audit.w.verify_audit(claim, report["audit"]))
