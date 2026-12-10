"""Verify exact PDF bytes using an INDEPENDENTLY trusted registry public key."""
import argparse
import sys
import swell
import merkle_time
import json
from pathlib import Path
from registry import verify_certificate
from build import canonical, digest
from revisions import edition, totals
from shared_papers import displayed
from notary_trust import key_hex, trusted_notaries


def verified_first_edition(pdf, certificate, trust, archive):
    """Return the exact PDF for the judge and a reference to its original allocation."""
    from publication import original_pdf
    original = original_pdf(pdf, certificate, trust)
    payload = verify_certificate(certificate, original, trust)
    if payload.get("build_profile") != "pdflatex-v1":
        raise ValueError("The chain must start with a certified LaTeX PDF")
    if payload.get("history") or payload.get("abstract_proofs"):
        raise ValueError("A first edition must contain only its own allocation")
    if digest(archive) != payload.get("source_archive_sha256"):
        raise ValueError("Source archive does not match this certificate")
    amount = displayed(payload)
    return original, {
        "registry_id": payload["registry_id"], "allocation_id": payload["allocation_id"],
        "certificate_sha256": digest(canonical(certificate)), "pdf_sha256": digest(original),
        "source_archive_sha256": payload["source_archive_sha256"],
        "recorded_seconds": amount["recorded_seconds"], "modeled_seconds": amount["modeled_seconds"],
        "estimated_active_ms": amount["estimated_active_ms"],
    }


def check_sampled_certificate(cert, trust, *, required=False):
    if cert.get("kind") == "paper-presence-sampled-time-certificate-v2":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/sampled_time"))
        import edition_audit
        count = edition_audit.check_envelope(cert, trust)
        return cert["certificate"], {"puzzle": "verified", "policy": edition_audit.w.POLICY,
                                     "sampled_seconds": count}
    if cert.get("payload", {}).get("scoped_time", {}).get("policy") == merkle_time.SAMPLED_POLICY:
        # verify_certificate subsequently checks these openings and the order proof before any output.
        audit = cert["payload"]["scoped_time"]["audit"]
        return cert, {"puzzle": "verified", "policy": audit["policy"], "sampled_seconds": len(audit["openings"])}
    if required:
        raise ValueError("Missing required sampled-time puzzle and proofs")
    return cert, None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("pdf", type=Path)
    p.add_argument("certificate", type=Path)
    trusted = p.add_mutually_exclusive_group(required=True)
    trusted.add_argument("--trusted-registry-json", help=argparse.SUPPRESS)
    trusted.add_argument("--trust", type=Path,
                   help="Registry trust.json obtained independently of the claimant")
    p.add_argument("--source-archive", type=Path, help="Check the private source ZIP against this certificate")
    p.add_argument("--chain-root", action="store_true", help="Check eligibility as a first edition, including 0.6 receipts")
    p.add_argument("--parent-certificate", type=Path, help="Check the preceding certificate against the signed link")
    p.add_argument("--observed-abstract", type=Path, help="Check the private OCR transcript against its signed commitment")
    p.add_argument("--compare-camera-certificate", type=Path, action="append", default=[],
                   help="Check additional disclosed camera histories from the same recording credential for forks")
    p.add_argument("--require-camera-audit", action="store_true",
                   help="Require a verified timestamped sample for every device contributing time to the current edition")
    p.add_argument("--trusted-notaries", type=Path,
                   help="Reader-controlled JSON mapping independent notary names to Ed25519 public keys")
    p.add_argument("--personal-notary-key-file", type=Path,
                   help="Allow personal-test links signed by this separately obtained public key")
    p.add_argument("--compare-allocation",nargs=3,action="append",default=[],type=Path,
                   metavar=("PDF","CERTIFICATE","TRUST"),help="Verify another signed edition and check both histories for double allocation")
    p.add_argument("--require-sampled-time-audit", action="store_true",
                   help="Require the signed v2 delay puzzle and every sampled timestamp opening")
    scope_policy=p.add_mutually_exclusive_group()
    scope_policy.add_argument("--allow-legacy-comparison",action="store_true",
                   help="Inspect disclosed markers without requiring every credential and proof")
    scope_policy.add_argument("--require-scoped-time",action="store_true",
                   help="Require timestamped proofs and independently pinned recording credentials for every credited second")
    args = p.parse_args()
    try:
        from publication import original_pdf
        cert = json.loads(args.certificate.read_text())
        pdf = args.pdf.read_bytes()
        trust = json.loads(args.trust.read_text() if args.trust else args.trusted_registry_json)
        cert, sampled = check_sampled_certificate(cert, trust, required=args.require_sampled_time_audit)
        root = None
        if args.chain_root:
            if not args.source_archive:
                raise ValueError("--chain-root requires --source-archive")
            original, root = verified_first_edition(pdf, cert, trust, args.source_archive.read_bytes())
            payload = cert["payload"]
        else:
            original = original_pdf(pdf,cert,trust)
            pins = trusted_notaries(args.trusted_notaries) if "continuity" in cert["payload"] else None
            personal = key_hex(args.personal_notary_key_file.read_text().strip()) if args.personal_notary_key_file else None
            payload = verify_certificate(cert, original, trust, notaries=pins, personal_key=personal)
            if args.source_archive and digest(args.source_archive.read_bytes()) != payload.get("source_archive_sha256"):
                raise ValueError("Source archive does not match this certificate")
        from scoped_time import compare_verified
        verified = [(cert,trust)]
        for other_pdf,other_cert,other_trust in args.compare_allocation:
            comparison = json.loads(other_cert.read_bytes())
            authority = json.loads(other_trust.read_bytes())
            comparison, _ = check_sampled_certificate(comparison, authority)
            comparison_pdf = original_pdf(other_pdf.read_bytes(),comparison,authority)
            verify_certificate(comparison,comparison_pdf,authority,
                notaries=trusted_notaries(args.trusted_notaries) if "continuity" in comparison["payload"] else None,
                personal_key=key_hex(args.personal_notary_key_file.read_text().strip()) if args.personal_notary_key_file else None)
            verified.append((comparison,authority))
        strict_scope = args.require_scoped_time or bool(args.compare_allocation and not args.allow_legacy_comparison)
        seconds = compare_verified(verified,require_scoped=strict_scope)
        if args.require_scoped_time and seconds["directly_timestamp_checked_seconds"] != seconds["distinct_seconds"]:
            raise ValueError("Exhaustive timestamp evidence was required for every credited second")
        seconds["required_independent_credential_pins"] = strict_scope
        if args.compare_camera_certificate:
            from camera_audit import check_report
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            if "camera_audit" not in payload:
                raise ValueError("The primary certificate contains no timestamped camera audit")
            seen = {}
            check_report(payload["camera_audit"], payload["work_id"], trust["public_key"], seen)
            signer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["public_key"]))
            for path in args.compare_camera_certificate:
                other = json.loads(path.read_bytes())
                other, _ = check_sampled_certificate(other, trust)
                body = other["payload"]
                signer.verify(bytes.fromhex(other["signature"]), canonical(body))
                if body["registry_id"] != trust["registry_id"]:
                    raise ValueError("Conflicting registry identity")
                check_report(body["camera_audit"], body["work_id"], trust["public_key"], seen,
                             credited_seconds=body["credited_seconds"])
        if args.observed_abstract:
            from visible_abstract import descriptor
            opening = json.loads(args.observed_abstract.read_bytes())
            if descriptor(payload.get("continuity", {}).get("base_certificate", cert)["payload"]["pdf_sha256"], opening) != payload.get("visible_abstract"):
                raise ValueError("Abstract transcript differs from the certified observation")
        if args.parent_certificate:
            parent = json.loads(args.parent_certificate.read_text())
            history = payload.get("history", [])
            from chaining import record
            last = record(parent) if "continuity" in payload else edition(parent)
            if not history or history != [*parent["payload"].get("history", []), last]:
                raise ValueError("Parent certificate does not match the signed revision history")
        contributions = [payload] + [item["body"] for item in payload.get("team", {}).get("contributions", [])]
        devices = sum(c["credited_seconds"] > 0 for c in contributions)
        camera_windows = len(payload.get("camera_audit", {}).get("slots", []))
        audited_devices = int(payload["credited_seconds"] > 0 and camera_windows > 0)
        if args.require_camera_audit and (not audited_devices or audited_devices != devices):
            raise ValueError(f"Camera audit requirement unmet: {audited_devices} of {devices} contributing devices have verified samples")
    except Exception as e:
        p.exit(1, f"REJECTED: {e}\n")
    amount = displayed(payload)
    activity = [sample for c in contributions for sample in c.get("sampled_activity", {}).get("samples", [])]
    history = totals(payload)
    witness = None
    edition_payload = payload
    while "continuity" in edition_payload:
        link = edition_payload["continuity"]
        if link["personal_witness"]:
            witness = "includes-personal-test"
            break
        witness = "independently-trusted"
        edition_payload = link["parent"]["payload"]
    print(json.dumps({**({"sampled_time_audit": sampled} if sampled else {}), "allocation_comparison": seconds, "continuity_witness": witness, "current_witness_mode": payload.get("continuity", {}).get("witness_mode"), **({"chain_root": root} if root else {}),
                     "team_totals": payload.get("team", {}).get("totals"), "verified": True,
                     "document": "original" if original==pdf else "signed publication copy",
                     "version_history": history, "abstract_judge_proofs_verified": len(payload.get("abstract_proofs", [])),
                     "engagement_proof_batches_verified": sum(len(c.get("engagement",{}).get("proofs",[])) for c in contributions),
                     "engagement_windows_verified": sum(e["modeled_seconds"]//30 if e.get("model")==swell.MODEL else len(e.get("classes",[])) for e in (c.get("engagement",{}) for c in contributions)),
                     "credited_seconds": amount["recorded_seconds"],
                     "pdf_sha256": payload["pdf_sha256"], "registry_id": payload["registry_id"],
                     "proof_type": payload["proof_type"], "zero_knowledge": False,
                     "estimated_active_project_seconds": (amount["estimated_active_ms"]/1000 if amount["estimated_active_ms"] is not None else None),
                     "modeled_presence_seconds": amount["modeled_seconds"],
                     "passive_liveness": payload.get("passive_liveness"),
                     "camera_windows_verified": camera_windows,
                     "current_edition_contributing_devices": devices,
                     "current_edition_devices_with_verified_camera_samples": audited_devices,
                     "activity_zk_verified": sum(item["outcome"] in ("positive","negative") for item in activity),
                     "activity_positive": sum(item["outcome"] == "positive" for item in activity),
                     "meaning": "Trusted registry attests one irreversible allocation to these PDF bytes."}, indent=2))


if __name__ == "__main__":
    main()

