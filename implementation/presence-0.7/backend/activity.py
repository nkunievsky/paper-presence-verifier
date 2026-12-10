"""EZKL helpers and verification of historical saved-entry-file spot checks."""

import asyncio
import hashlib
import inspect
import json
from pathlib import Path
import tempfile

from build import canonical

DATA = Path(__file__).with_name("zkdata")
SCHEME = "ezkl-sampled-face-edit-v1"
ZERO = "00" * 32
ONE = "01" + "00" * 31


def tag(registry, work, trial):
    return hashlib.sha256(canonical([SCHEME, registry, work, trial])).digest()[:16]


def field(n):
    return n.to_bytes(32, "little").hex()


def prove(values, artifacts, *, srs=DATA / "public.srs"):
    import ezkl

    if ezkl.__version__ != "23.0.5":
        raise ValueError("Expected EZKL 23.0.5")
    with tempfile.TemporaryDirectory(prefix="presence-private-proof-") as directory:
        base = Path(directory)
        inputs, witness, proof = [
            str(base / name) for name in ("input", "witness", "proof")
        ]
        Path(inputs).write_text(json.dumps({"input_data": [values]}))
        result = ezkl.gen_witness(inputs, str(artifacts / "model.compiled"), witness)
        if inspect.isawaitable(result):

            async def finish():
                return await result

            asyncio.run(finish())
        ezkl.prove(
            witness,
            str(artifacts / "model.compiled"),
            str(artifacts / "pk.key"),
            proof,
            srs_path=str(srs),
        )
        obj = json.loads(Path(proof).read_text())
        commitment = ezkl.poseidon_hash([field(v) for v in values])[0]
        if obj["instances"][0][0] != commitment:
            raise ValueError("Proof input disagrees with the captured sample")
        # Only serialized proof bytes and public instances are needed by EZKL.
        public = {
            k: obj[k] for k in ("proof", "instances", "transcript_type") if k in obj
        }
        return {"commitment": commitment, "proof": public}


def verify_sample(sample, registry, work):
    import ezkl

    if ezkl.__version__ != "23.0.5":
        raise ValueError("Unexpected proof engine version")
    instances = sample["proof"]["instances"]
    decision = {"positive": ONE, "negative": ZERO}[sample["outcome"]]
    expected = [
        sample["commitment"],
        decision,
        *map(field, tag(registry, work, sample["id"])),
    ]
    if instances != [expected]:
        raise ValueError("Activity proof disagrees with the work, sample, or decision")
    verify_instances(sample["proof"], expected, DATA)


def verify_instances(public_proof, expected, artifacts, *, srs=DATA / "public.srs"):
    import ezkl
    if ezkl.__version__ != "23.0.5" or public_proof.get("instances") != [expected]:
        raise ValueError("Incorrect proof policy or public inputs")
    with tempfile.TemporaryDirectory() as directory:
        proof = Path(directory) / "proof"
        proof.write_bytes(canonical(public_proof))
        try:
            verified = ezkl.verify(
                str(proof),
                str(artifacts / "settings.json"),
                str(artifacts / "vk.key"),
                srs_path=str(srs),
            )
        except RuntimeError as error:
            raise ValueError("Invalid activity proof") from error
        if not verified:
            raise ValueError("Invalid activity proof")


def verify_report(report, registry, work):
    if report["scheme"] != SCHEME:
        raise ValueError("Unknown activity policy")
    seen = set()
    for item in report["samples"]:
        if item["id"] in seen:
            raise ValueError("Duplicate activity sample")
        seen.add(item["id"])
        if item["outcome"] in ("positive", "negative"):
            verify_sample(item, registry, work)
        elif item["outcome"] not in ("interrupted", "missed", "proof_failed"):
            raise ValueError("Unresolved activity sample")


def legacy_report(db, work):
    """Carry pre-upgrade observations into a pending allocation or peer envelope."""
    samples = []
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='activity_trials'").fetchone():
        for trial, outcome, evidence in db.execute(
            "SELECT id,outcome,evidence FROM activity_trials WHERE work=? ORDER BY rowid", (work,)
        ):
            # A worker from the previous registry cannot complete after restart.
            if outcome in ("scheduled", "proving"):
                outcome, evidence = "interrupted", None
            samples.append({"id": trial, "outcome": outcome, **json.loads(evidence or "{}")})
    return {"scheme": SCHEME, "samples": samples}
