"""Issue and check continuity against a committed, still-open LaTeX edition."""
from functools import lru_cache
import hmac
import json
from pathlib import Path
import random
import io
import sqlite3
from zipfile import ZipFile
import sys
from types import SimpleNamespace

from build import canonical
from consolidate import consolidate, source_descriptor
from revisions import edition
from shared_papers import displayed

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "continuity"))
from compare import finish, github_comparison, saved_session, verify_session
from continuity_source import open_edition, verify_reference
from notary import personal_notary_key
from notary_trust import local_public_key, trusted_notaries, witness_key
from protocol import HOST, MODEL, REQUEST_POLICY, VERSION, request_bytes
from zk import check_tools, compute

POLICY = "consolidated-latex-chain-v1"
DRAWS = 2


def record(cert):
    amounts = displayed(cert["payload"])
    return {**edition(cert), "credited_seconds": amounts["recorded_seconds"],
            "modeled_seconds": amounts["modeled_seconds"], "estimated_active_ms": amounts["estimated_active_ms"]}


def lineage(parent):
    result = []
    while parent:
        result.append(parent)
        p = parent["payload"]
        if p.get("history") and "continuity" not in p:
            raise ValueError("Choose an independent first edition or a consolidated-LaTeX chain")
        parent = p.get("continuity", {}).get("parent")
    return list(reversed(result))


def current_ref(registry_id, work_id, desc):
    return {"registry_id": registry_id, "work_id": work_id, "judge_source": desc}


def selection(history, seed):
    if len(history) == 1:
        return []
    weights = [item["credited_seconds"] for item in history[:-1]]
    rng = random.Random(int(seed, 16))
    draws = []
    for _ in range(DRAWS):
        ticket = rng.randrange(sum(weights))
        for i, weight in enumerate(weights):
            if ticket < weight:
                draws.append(i)
                break
            ticket -= weight
    return draws


def required(history, draws):
    return list(dict.fromkeys([len(history) - 1, *draws]))


def issue(registry, work, files, snapshot, options, base=None):
    parent_id = options["parent"]
    if work["id"] == parent_id:
        raise ValueError("The predecessor must be an earlier finalized edition")
    _, parent = registry.artifact(parent_id)
    ancestors = lineage(parent)
    history = [record(cert) for cert in ancestors]
    if base:
        source, salt, ref = open_edition(registry.state_dir, base)
    else:
        source = consolidate(files, work["entry"])
        salt = hmac.digest(bytes.fromhex(work["salt"]), canonical([POLICY, snapshot]), "sha256")
        ref = current_ref(registry.trust["registry_id"], work["id"], source_descriptor(salt, source))
    desc = source_descriptor(salt, source)
    seed = hmac.digest(bytes.fromhex(registry.keys["nullifier_key"]),
                       canonical([POLICY, ref, history]), "sha256").hex()
    draws = selection(history, seed)
    provider, model = options["provider"], options["model"]
    if provider not in HOST or not MODEL.fullmatch(model):
        raise ValueError("Unknown provider or invalid model")
    key = options.get("api_key", "").encode("ascii")
    local = options.get("local_notary") is True
    github = options.get("github_repository")
    if github and (local or "notary_key" in options): raise ValueError("Conflicting witness choices")
    notary_key = None if github else personal_notary_key(registry.state_dir)[1] if local else options["notary_key"]
    pins = trusted_notaries()
    personal_key = local_public_key(registry.state_dir)
    if not github: notary_key = witness_key(notary_key, local, pins, personal_key)
    if "continuity" in parent["payload"]:
        verify_links(parent["payload"], registry.trust, pins, personal_key)
    args = SimpleNamespace(states=[registry.state_dir]*2, provider=provider, model=model,
                           notary_key=notary_key, local_notary=local, notary=options.get("notary"))
    check_tools()
    comparisons = []
    # Validate the entire selection before making the first paid request.
    if "attachment" in options:
        if not base or len(required(history, draws)) != 1:
            raise ValueError("The saved comparison does not cover the required history")
        attachment = options["attachment"]
        if attachment.get("policy") != REQUEST_POLICY:
            raise ValueError("A new evaluation at temperature 0 is required for this edition")
        if github and attachment.get("github_witness", {}).get("repository") != github:
            raise ValueError("Saved comparison uses another witness")
        comparisons.append(attachment)
        selected = []
    else:
        selected = [open_edition(registry.state_dir, ancestors[i]) for i in required(history, draws)]
    for old, _, _ in selected:
        request_bytes(provider, model, "0"*32, key, old, source)
    for previous in selected:
        pair = [previous, (source, salt, ref)]
        if github:
            comparisons.append(github_comparison(registry.state_dir, github, provider, model, key, pair))
            continue
        wire, private, receipt = saved_session(args, pair, key)
        comparisons.append(finish(provider, model, key, pair, wire, private, receipt, notary_key))
    chain = dict(policy=POLICY, evaluation_policy=REQUEST_POLICY, temperature=0, parent=parent, seed=seed, draws=draws, comparisons=comparisons,
                 witness_mode="github-actions" if github else "local" if local else "designated",
                 personal_witness=local, provider=provider, model=model)
    if github: chain["github_repository"] = github
    else: chain["notary_key"] = notary_key
    if base:
        chain["base_certificate"] = base
    return history, chain, salt, desc


@lru_cache(maxsize=64)
def verified_proof(serialized):
    # Successful verification can be reused within this process for identical public bytes.
    compute(json.loads(serialized))


def verify_links(payload, trust, pins=None, personal_key=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    issuer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["public_key"]))
    if pins is None:
        pins = trusted_notaries()
    seen_seconds = set()
    camera_slots = {}
    def count_once(p):
        if "camera_audit" in p:
            from camera_audit import check_report
            check_report(p["camera_audit"], p["work_id"], trust["public_key"], camera_slots,
                         credited_seconds=p["credited_seconds"])
        contributors = [p, *[e["body"] for e in p.get("team", {}).get("contributions", [])]]
        for contributor in contributors:
            for marker in contributor["nullifiers"]:
                if marker in seen_seconds:
                    raise ValueError("An allocation second appears twice in this history")
                seen_seconds.add(marker)
    count_once(payload)
    while "continuity" in payload:
        chain = payload["continuity"]
        local = chain.get("personal_witness")
        mode = chain.get("witness_mode", "local" if local else "designated")
        if type(local) is not bool or mode not in ("local","designated","github-actions") or local != (mode=="local"):
            raise ValueError("Inconsistent continuity witness mode")
        if mode == "github-actions":
            from github_witness import repository, verify_evidence
            repository(chain["github_repository"])
            if "notary_key" in chain: raise ValueError("Ambiguous GitHub witness identity")
        else:
            signer = witness_key(chain["notary_key"], local, pins, personal_key)
        ancestors = lineage(chain["parent"])
        history = [record(cert) for cert in ancestors]
        ids = [c["payload"]["allocation_id"] for c in ancestors] + [payload["allocation_id"]]
        if (chain["policy"] != POLICY or payload["history"] != history or len(set(ids)) != len(ids)
                or payload["abstract_proofs"] or payload["build_profile"] != "pdflatex-v1"):
            raise ValueError("Invalid certified edition history")
        parent = ancestors[-1]
        if parent["payload"]["registry_id"] != trust["registry_id"]:
            raise ValueError("Predecessor belongs to a different issuer")
        issuer.verify(bytes.fromhex(parent["signature"]), canonical(parent["payload"]))
        count_once(parent["payload"])
        import scoped_time
        original = parent["payload"].get("continuity", {}).get("base_certificate", parent)
        accounting = original["payload"]
        scoped_time.verify(accounting, trust["public_key"], trust.get("scoped_credentials", {}).get(trust["public_key"]))
        if accounting.get("scoped_time", {}).get("policy") in (scoped_time.private_time.POLICY, scoped_time.merkle_time.POLICY, scoped_time.merkle_time.SAMPLED_POLICY):
            import engagement
            engagement.verify(accounting, accounting["engagement"])
        if "team" in parent["payload"]:
            from shared_papers import verify_team
            verify_team(parent["payload"], trust)
        draws = selection(history, chain["seed"])
        if chain["draws"] != draws:
            raise ValueError("Invalid historical sample")
        ref = None if chain.get("base_certificate") else current_ref(
            trust["registry_id"], payload["work_id"], payload["judge_source"])
        policy = chain.get("evaluation_policy", VERSION)
        if policy == REQUEST_POLICY:
            if type(chain.get("temperature")) is not int or chain["temperature"] != 0:
                raise ValueError("Expected a temperature-zero continuity evaluation")
        elif policy != VERSION or "temperature" in chain:
            raise ValueError("Unrecognized continuity evaluation settings")
        for idx, proof in zip(required(history, draws), chain["comparisons"], strict=True):
            old, new = proof["editions"]
            earlier = verify_reference(old, ancestors[idx], trust)
            base = chain.get("base_certificate")
            if base:
                current = verify_reference(new, base, trust)
            else:
                if new != ref:
                    raise ValueError("Proof targets a different open edition")
                current = ref["judge_source"]["commitment"]
            if (proof["policy"] != policy or proof["model"] != chain["model"]
                    or proof["session"]["body"]["provider"] != chain["provider"]
                    or proof["source_commitments"] != [earlier, current]):
                raise ValueError("Continuity proof differs from the certified editions or model")
            if mode == "github-actions":
                evidence = proof.get("github_witness", {})
                if evidence.get("repository") != chain["github_repository"]: raise ValueError("Wrong GitHub witness repository")
                signer = verify_evidence(evidence, proof["session"])
            elif "github_witness" in proof: raise ValueError("Witness evidence disagrees with certificate")
            verify_session(proof["session"], signer)
            verified_proof(canonical(proof))
        payload = parent["payload"]


def archived_sources(state, payload):
    from build import digest
    from pathlib import PurePosixPath

    with sqlite3.connect((Path(state) / "registry.sqlite3").resolve().as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("""SELECT w.entry,s.archive FROM works w JOIN source_archives s
            ON w.id=s.work WHERE w.id=?""", (payload["work_id"],)).fetchone()
    if row is None:
        raise ValueError("Certified source archive is unavailable")
    entry, archive = row
    if digest(archive) != payload["source_archive_sha256"]:
        raise ValueError("Archive differs from the certified manuscript")
    with ZipFile(io.BytesIO(archive)) as bundle:
        files = {}
        for name in bundle.namelist():
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name or name in files:
                raise ValueError("Invalid path in the certified archive")
            files[name] = bundle.read(name)
    return entry, files


def render_archived_footnote(state, original, payload, history, chain, *, comment_mode=None):
    """Typeset the certified source again and preserve the original signed PDF prefix."""
    from build import render_snapshot
    from pypdf import PdfReader, PdfWriter

    entry, files = archived_sources(state, payload)
    time = displayed(payload)
    values = (time["recorded_seconds"], time["modeled_seconds"], time["estimated_active_ms"],
              history, "team" in payload, chain)
    rendered, _ = render_snapshot(files, entry, "pdflatex-v1", values, comment_mode=comment_mode)
    # The active catalog must use the new document's destinations and outlines as well as its pages.
    reader = PdfReader(io.BytesIO(rendered))
    writer = PdfWriter(io.BytesIO(original), incremental=True)
    catalog = reader.root_object.clone(writer)
    writer.root_object.clear()
    writer.root_object.update(catalog)
    result = io.BytesIO()
    writer.write(result)
    data = result.getvalue()
    if not data.startswith(original):
        raise ValueError("PDF update lost the certified original")
    return data
