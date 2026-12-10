"""Folder discovery and signed, paper-specific contributions. Private keys stay local."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from build import canonical, digest
import scoped_time
import engagement
from activity import legacy_report, verify_report
from validator import PAD_POLICIES, MIXED_PAD, pad_coverage

DIRECTORY = ".paper-presence"
FORMAT = "shared-paper-v1"


def paper_id(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("Invalid shared paper identifier")
    return value


def location(root, *parts):
    base = Path(root).resolve(strict=True)
    path = base.joinpath(DIRECTORY, *parts)
    if not path.is_relative_to(base / DIRECTORY) or path.resolve() != path:
        raise ValueError("Invalid shared paper path")
    return path


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".sync-", delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(canonical(value))
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Invalid shared paper record")
    return json.loads(path.read_bytes())


def signed(registry, body):
    return {"body": body, "signature": registry.signer.sign(canonical(body)).hex()}


def checked(envelope, kind):
    try:
        body = envelope["body"]
        if body["kind"] != kind:
            raise ValueError("Unexpected shared paper record type")
        if not re.fullmatch(r"[0-9a-f]{64}", body["issuer"]["public_key"]):
            raise ValueError("Invalid contributor public key")
        public = bytes.fromhex(body["issuer"]["public_key"])
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope["signature"]), canonical(body))
        paper_id(body["issuer"]["registry_id"])
        return body
    except (InvalidSignature, KeyError, TypeError, AttributeError) as e:
        raise ValueError("Invalid shared paper signature or record") from e


def manifest(reg, work):
    return signed(reg, dict(kind=FORMAT, id=work["id"], title=work["title"], entry=work["entry"], issuer=reg.trust))


def validate_manifest(doc):
    m = checked(doc, FORMAT)
    paper_id(m["id"])
    entry = PurePosixPath(m["entry"])
    if (entry.is_absolute() or ".." in entry.parts or "\\" in m["entry"] or
            entry.suffix.lower() not in {".tex", ".txt", ".md"} or not isinstance(m["title"], str)
            or not 0 < len(m["title"]) <= 160):
        raise ValueError("Invalid shared manuscript entry or title")
    return m


def closed(root, doc):
    m = doc["body"]
    path = location(root, m["id"], "closed.json")
    if not path.exists():
        return False
    event = checked(read(path), "closed-v1")
    if event["issuer"] != m["issuer"] or event["paper"] != digest(canonical(doc)):
        raise ValueError("Invalid shared paper closure")
    return True


def listing(root):
    base = location(root)
    result = []
    if base.exists():
        for path in sorted(base.glob("*/paper.json")):
            doc = read(location(root, paper_id(path.parent.name), "paper.json"))
            m = validate_manifest(doc)
            if m["id"] != path.parent.name:
                raise ValueError("Shared paper directory differs from its manifest")
            if not closed(root, doc):
                result.append({k: m[k] for k in ("id", "title", "entry")})
    return result


def contributor_record(reg, work, doc, seq, state, db):
    body = dict(kind="paper-contribution-v1", paper=digest(canonical(doc)), issuer=reg.trust,
                work_id=work["id"], sequence=seq, state=state)
    if state == "ready":
        markers = [row[0] for row in db.execute("SELECT nullifier FROM eligible_credits WHERE work=? ORDER BY epoch", (work["id"],))]
        body.update(nullifiers=markers, credited_seconds=len(markers))
        body["sampled_activity"] = legacy_report(db, work["id"])
        reg.scoped.attach(db,body)
        body["engagement"] = engagement.report_for(db, evidence_context(body))
        rows = db.execute("""SELECT cp.policy,count(*) FROM eligible_credits c JOIN credit_policies cp
            ON c.nullifier=cp.nullifier WHERE c.work=? GROUP BY cp.policy""", (work["id"],))
        pad_id, screened = pad_coverage([dict(policy=json.loads(policy), credited_seconds=n) for policy,n in rows])
        body["passive_liveness"] = dict(policy_id=pad_id, screened_seconds=screened,
                                        windows=reg.pad_counts(db, work["id"]), attestation="registry-signed")
    return signed(reg, body)


def evidence_context(body):
    # The existing proof circuit accepts two binding strings for edition and artifact.
    # A contribution binds to a signed project manifest before the final PDF exists.
    return {**body, "registry_id": body["issuer"]["registry_id"],
            "allocation_id": "team-contribution-v1", "pdf_sha256": body["paper"]}


def read_contributions(root, doc):
    folder = location(root, doc["body"]["id"], "contributions")
    selected = {}
    for path in sorted(folder.glob("*.json")):
        envelope = read(path)
        b = checked(envelope, "paper-contribution-v1")
        validate_scope(b, doc)
        key = b["issuer"]["public_key"]
        old = selected.get(key)
        if old and old["body"]["sequence"] == b["sequence"] and old != envelope:
            raise ValueError("Conflicting signed contributions. Resolve folder sync before finalizing.")
        if old is None or b["sequence"] > old["body"]["sequence"]:
            selected[key] = envelope
    if any(x["body"]["state"] != "ready" for x in selected.values()):
        raise ValueError("A synced contributor is recording. Ask them to stop and let the folder sync.")
    return [selected[k] for k in sorted(selected)]


def validate_scope(body, doc):
    if (body["paper"] != digest(canonical(doc)) or body["work_id"] != doc["body"]["id"]
            or body["issuer"]["public_key"] == doc["body"]["issuer"]["public_key"]
            or type(body["sequence"]) != int or body["sequence"] < 1):
        raise ValueError("Contribution is not valid for this paper")


def aggregate(doc, contributions, owner_markers, owner_report, pins=None):
    seen = set(owner_markers)
    devices = set()
    issuers = {doc["body"]["issuer"]["registry_id"]}
    recorded = len(owner_markers)
    modeled = owner_report["modeled_seconds"]
    active = owner_report["estimated_active_ms"] or 0
    count = int(bool(recorded))
    for envelope in contributions:
        b = checked(envelope, "paper-contribution-v1")
        validate_scope(b, doc)
        key = b["issuer"]["public_key"]
        registry = b["issuer"]["registry_id"]
        markers = b["nullifiers"]
        if (key in devices or registry in issuers or b["state"] != "ready" or type(b["credited_seconds"]) != int
                or not isinstance(markers, list) or len(markers) != b["credited_seconds"]
                or any(not isinstance(x, str) or not re.fullmatch(r"[0-9a-f]{64}", x) for x in markers)
                or len(set(markers)) != len(markers) or seen.intersection(markers)):
            raise ValueError("Duplicate or invalid team time")
        seen.update(markers)
        devices.add(key)
        issuers.add(registry)
        pad = b["passive_liveness"]
        if (pad["policy_id"] not in (*PAD_POLICIES, MIXED_PAD) or pad["attestation"] != "registry-signed"
                or type(pad["screened_seconds"]) != int or not 0 <= pad["screened_seconds"] <= len(markers)
                or set(pad["windows"]) != {"passed", "rejected", "inconclusive"}
                or any(type(n) != int or n < 0 for n in pad["windows"].values())
                or (pad["screened_seconds"] and not pad["windows"]["passed"])):
            raise ValueError("Invalid contributor liveness coverage")
        scoped_time.verify(b,key,(pins or {}).get(key))
        engagement.verify(evidence_context(b), b["engagement"])
        verify_report(b["sampled_activity"], registry, b["work_id"])
        recorded += len(markers)
        count += int(bool(markers))
        modeled += b["engagement"]["modeled_seconds"]
        active += b["engagement"]["estimated_active_ms"] or 0
    return dict(recorded_seconds=recorded, modeled_seconds=modeled, estimated_active_ms=active if modeled else None,
                contributor_devices=count)


def verify_team(payload, trust):
    t = payload["team"]
    m = validate_manifest(t["paper"])
    if m["issuer"] != {k:trust[k] for k in ("registry_id","public_key")} or m["id"] != payload["work_id"]:
        raise ValueError("Team paper and finalizing authority differ")
    totals = aggregate(t["paper"], t["contributions"], payload["nullifiers"], payload["engagement"], trust.get("scoped_credentials"))
    if totals != t["totals"]:
        raise ValueError("Team time differs from the verified contributions")


def displayed(payload):
    if "team" in payload:
        return payload["team"]["totals"]
    e = payload.get("engagement") or {}
    return dict(recorded_seconds=payload["credited_seconds"], modeled_seconds=e.get("modeled_seconds", 0),
                estimated_active_ms=e.get("estimated_active_ms"))
