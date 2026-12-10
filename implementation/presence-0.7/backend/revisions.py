"""Read historical certificate fields for verification and publication."""
from build import canonical, digest, duration


def edition(certificate):
    p = certificate["payload"]
    e = p.get("engagement") or {}
    return {
        **({"visible_abstract": p["visible_abstract"]} if "visible_abstract" in p else {}),
        "work_id": p["work_id"], "allocation_id": p["allocation_id"],
        "pdf_sha256": p["pdf_sha256"], "certificate_sha256": digest(canonical(certificate)),
        "credited_seconds": p["credited_seconds"], "modeled_seconds": e.get("modeled_seconds", 0),
        "estimated_active_ms": e.get("estimated_active_ms"),
    }


def history_statement(recorded, history):
    if not history:
        return ""
    prior = sum(v["credited_seconds"] for v in history)
    return (f"Version {len(history) + 1} added {duration(recorded * 1000)} of recorded presence. "
            f"Earlier versions account for {duration(prior * 1000)}. "
            f"Total across this version history: {duration((prior + recorded) * 1000)}.")


def totals(payload):
    from shared_papers import displayed
    current = displayed(payload)
    versions = payload.get("history", [])
    recorded = current["recorded_seconds"] + sum(v["credited_seconds"] for v in versions)
    modeled = current.get("modeled_seconds", 0) + sum(v["modeled_seconds"] for v in versions)
    estimates = [v["estimated_active_ms"] for v in versions] + [current.get("estimated_active_ms")]
    return {"version": len(versions) + 1, "recorded_seconds": recorded, "modeled_seconds": modeled,
            "estimated_active_ms": sum(x for x in estimates if x is not None) if modeled else None}


def judged_ancestors(history):
    return history if len(history) < 2 else [history[0], history[-1]]


def judge_context(payload, ancestor, old_abstract):
    return {"registry": payload["registry_id"], "work": payload["work_id"],
            "earlier_certificate": ancestor["certificate_sha256"], "earlier_pdf": ancestor["pdf_sha256"],
            "earlier_abstract": old_abstract, "current_pdf": payload["pdf_sha256"],
            "current_abstract": payload["visible_abstract"]}
