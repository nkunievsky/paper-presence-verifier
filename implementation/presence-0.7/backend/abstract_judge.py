"""Read-only verification of historical abstract-judge proofs."""
import hashlib
import json
from pathlib import Path
import sys

from build import canonical, digest

MODEL = "google/flan-t5-small"
REVISION = "0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab"
VERSION = "flan-t5-small-visible-project-v1"
DATA = Path(sys.prefix) / "share" / "paper-presence" / VERSION
APPROVED_HASHES = {
    "model.onnx": "d0dfc3d77ef5af9303390236dfb04151dff698568a568a947a97927a44f932d9",
    "tokenizer.json": "fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a",
}
LENGTH = 512
PROMPT = ("Do the two abstracts describe successive versions of the same specific research "
          "project? Sharing a topic is insufficient. Answer yes or no.\n"
          "Earlier abstract: {parent}\nNew abstract: {child}\nAnswer:")


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest():
    path = DATA / "inference.json"
    if not path.exists():
        raise ValueError("Install the pinned local FLAN-T5 judge artifacts to verify this historical receipt")
    info = json.loads(path.read_text())
    if (info["model"] != MODEL or info["revision"] != REVISION or info["version"] != VERSION
            or info["prompt_sha256"] != digest(PROMPT.encode()) or info["length"] != LENGTH
            or info["hashes"] != APPROVED_HASHES):
        raise ValueError("Judge configuration differs from the approved policy")
    for name in ("model.onnx", "tokenizer.json"):
        if file_hash(DATA / name) != info["hashes"][name]:
            raise ValueError("Judge artifact differs from its installed manifest")
    return info


def proof_policy():
    # Only independently installed local artifacts can authorize a proof.
    path = DATA / "proof-policy.json"
    if not path.exists():
        raise ValueError("The verification policy for this historical abstract judge is unavailable.")
    policy = json.loads(path.read_text())
    if policy["inference"] != digest(canonical(manifest())):
        raise ValueError("Proving policy belongs to a different judge")
    for name in ("settings.json", "vk.key", "public.srs"):
        if file_hash(DATA / name) != policy["hashes"][name]:
            raise ValueError("Verifier artifacts differ from the installed proof policy")
    return policy


def tag(context):
    return hashlib.sha256(canonical([VERSION, context])).digest()[:16]


def verify_link(result, context):
    from activity import verify_instances, field
    policy = proof_policy()
    if result["judge"] != VERSION or result["policy"] != digest(canonical(policy)) or result["context"] != context:
        raise ValueError("Revision judge, policy, or abstract link differs")
    scales = json.loads((DATA / "settings.json").read_text())["model_output_scales"]
    expected = [result["commitment"], field(2 << scales[0]), *(field(n << scales[1]) for n in tag(context))]
    if result["proof"]["instances"] != [expected]:
        raise ValueError("The judge did not prove same_project for these visible abstracts")
    verify_instances(result["proof"], expected, DATA, srs=DATA / "public.srs")
