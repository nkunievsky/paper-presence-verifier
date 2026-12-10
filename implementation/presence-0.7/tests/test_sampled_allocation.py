"""Offline regression vectors from ordinary finalization of a synthetic recording."""
import gzip
import json
from pathlib import Path

import pytest

import scoped_time
from registry import verify_certificate
from sampled_allocation import check


FIXTURE = Path(__file__).parent / "fixtures" / "sampled-allocation"


def edition():
    certificate = json.loads(gzip.decompress((FIXTURE / "certificate.json.gz").read_bytes()))
    return certificate, json.loads((FIXTURE / "trust.json").read_bytes())


def test_signed_sampled_allocation():
    certificate, trust = edition()
    body = verify_certificate(certificate, (FIXTURE / "paper.pdf").read_bytes(), trust)
    assert body["scoped_time"]["statement"] == "Audit puzzle solved."
    counts = scoped_time.compare_verified([(certificate, trust)] * 2, require_scoped=True)
    assert counts["distinct_allocations"] == 1
    assert counts["proven_scoped_seconds"] == counts["private_recording_seconds"] == 36
    assert counts["directly_timestamp_checked_seconds"] == 35


@pytest.mark.parametrize("change", ["pdf", "root", "puzzle", "position", "missing", "timestamp"])
def test_required_openings_are_bound_to_the_current_allocation(change):
    certificate, trust = edition()
    body = certificate["payload"]
    report = body["scoped_time"]
    audit = report["audit"]
    if change == "pdf":
        body["pdf_sha256"] = "56" * 32
    elif change == "root":
        report["root"] = "78" * 32
    elif change == "puzzle":
        audit["puzzle"]["steps"] -= 1
    elif change == "position":
        audit["openings"].reverse()
    elif change == "missing":
        audit["openings"].pop()
    else:
        audit["openings"][0]["signed_digest"] = "ab" * 32
    with pytest.raises(ValueError):
        check(body, trust["public_key"])


def test_sampled_evidence_cannot_be_read_as_exhaustive():
    certificate, trust = edition()
    body = certificate["payload"]
    body["scoped_time"]["policy"] = scoped_time.merkle_time.POLICY
    with pytest.raises(ValueError):
        scoped_time.verify(body, trust["public_key"])
