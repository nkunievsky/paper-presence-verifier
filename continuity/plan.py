# Executed in the reader's worker with the fixed policy.py definitions.
def require(condition, message):
    if not condition:
        raise ValueError(message)

def reference(ref, cert, endorsements):
    p = cert["payload"]
    fingerprint = digest(encoded(cert))
    require(ref["certificate_sha256"] == fingerprint and p["build_profile"] == "pdflatex-v1", "Incorrect manuscript reference")
    if "judge_source" in p:
        require("endorsement" not in ref, "Unexpected legacy endorsement")
        desc = p["judge_source"]
    else:
        endorsement = ref["endorsement"]
        body = endorsement["body"]
        require(not p.get("history") and not p.get("abstract_proofs") and body["kind"] == LINK and body["certificate_sha256"] == fingerprint, "Incorrect legacy source endorsement")
        endorsements.append(endorsement)
        desc = body["judge_source"]
    require(desc["policy"] == SOURCE_POLICY and re.fullmatch("[a-f0-9]{64}",desc["commitment"]), "Invalid source commitment")
    return desc["commitment"]

def plan_link(payload):
    chain = payload["continuity"]
    ancestors = lineage(chain["parent"])
    history = [record(cert) for cert in ancestors]
    require(chain["policy"] == POLICY and payload.get("history") == history and payload["build_profile"] == "pdflatex-v1" and not payload.get("abstract_proofs"), "Invalid certified revision history")
    require(chain.get("witness_mode") == "github-actions" and chain.get("personal_witness") is False and "notary_key" not in chain, "This reader requires an independently attested GitHub witness for every continuity link")
    policy = chain.get("evaluation_policy", VERSION)
    require((policy == REQUEST_POLICY and type(chain.get("temperature")) is int and chain["temperature"] == 0) or (policy == VERSION and "temperature" not in chain), "Unknown evaluation configuration")
    require(re.fullmatch("[0-9a-f]{64}",chain["seed"]), "Invalid historical sampling seed")
    draws = selection(history,chain["seed"])
    indexes = required(history,draws)
    require(encoded(draws)==encoded(chain["draws"]) and len(indexes)==len(chain["comparisons"]), "Historical comparisons differ from the prescribed sample")
    base = chain.get("base_certificate")
    if base is not None:
        original = base["payload"]
        require(not original.get("history") and "continuity" not in original and
                {k:v for k,v in payload.items() if k not in ("history","pdf_sha256","continuity")} ==
                {k:v for k,v in original.items() if k not in ("history","pdf_sha256")}, "Linked edition changed its original allocation")
    endorsements = []
    for index, proof in zip(indexes, chain["comparisons"]):
        old,new = proof["editions"]
        first = reference(old, ancestors[index], endorsements)
        if base is None:
            desc = payload["judge_source"]
            require(desc["policy"] == SOURCE_POLICY and new == current_ref(payload["registry_id"], payload["work_id"], desc), "Comparison targets another revision")
            second = desc["commitment"]
        else:
            second = reference(new,base,endorsements)
        body = proof["session"]["body"]
        require(proof["policy"] == policy and proof["model"] == chain["model"] and body["provider"] == chain["provider"] and body["kind"] == VERSION and body["host"] == HOST[body["provider"]] and proof["source_commitments"] == [first,second], "Continuity statement disagrees with the certified manuscripts or protocol")
    return endorsements
