"""Fit likelihood classes and compile 32 private five-channel observations per proof."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import sys
import ezkl
import onnx
from onnx import TensorProto, helper

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "prototype"))
from revisionproof.model import Graph

parser = argparse.ArgumentParser()
parser.add_argument(
    "--labels",
    type=Path,
    help="JSONL rows with engaged (0/1) and mask (0..31) per five-second window",
)
parser.add_argument("--out", type=Path, default=root / "presence/backend/hmmdata")
args = parser.parse_args()
out = args.out
out.mkdir(exist_ok=True)
if (out / "vk.key").exists():
    raise SystemExit("Use an empty output directory for a new policy")
rng = random.Random(211)


def synthetic():
    # Assumptions for exercising the pipeline, including quiet engagement
    # and automated changes to an unattended editor.
    for a in (0, 1):
        for _ in range(4000):
            quiet = rng.random() < 0.45
            rates = (
                [0.18, 0.015, 0.025, 0.045, 0.015]
                if not a
                else (
                    [0.06, 0.025, 0.04, 0.12, 0.025]
                    if quiet
                    else [0.45, 0.4, 0.20, 0.42, 0.13]
                )
            )
            yield dict(
                engaged=a,
                mask=sum(1 << i for i, p in enumerate(rates) if rng.random() < p),
            )


rows = (
    list(map(json.loads, args.labels.read_text().splitlines()))
    if args.labels
    else synthetic()
)
counts = [[1] * 32 for _ in range(2)]
seen = [0, 0]
for r in rows:
    a, m = r["engaged"], r["mask"]
    if type(a) != int or a not in (0, 1) or type(m) != int or not 0 <= m < 32:
        raise ValueError("Invalid labeled window")
    counts[a][m] += 1
    seen[a] += 1
if not all(seen):
    raise ValueError("Need labeled windows from both states")
probs = [[n / sum(row) for n in row] for row in counts]
# Coarsen learned joint likelihood ratios, then estimate the actual probability
# of each published class under each state. Correlated events are fitted jointly.
bins = [
    sum(math.log2(probs[1][m] / probs[0][m]) > t for t in (-1, -0.25, 0.25, 1, 3))
    for m in range(32)
]
ratios = []
for b in range(6):
    mass = [sum(row[m] for m in range(32) if bins[m] == b) for row in probs]
    ratios.append(mass[1] / mass[0] if mass[0] else 1.0)
policy = dict(
    version="engagement-hmm-1",
    calibration="labeled windows" if args.labels else "synthetic pilot",
    training_windows=seen,
    classes=bins,
    likelihood_ratios=ratios,
    alpha=0.995,
    beta=0.005,
    prior=0.5,
    channels=[
        "document",
        "keyboard_selection",
        "mouse_selection",
        "visible_range",
        "navigation",
    ],
)
(out / "policy.json").write_text(json.dumps(policy, sort_keys=True))
g = Graph()
mask = g.slice("input", 0, 32)
# 0 denotes invalid; class b is published as b+1.
matches = [
    g.op("Mul", g.cast(g.op("Equal", mask, g.scalar(m))), g.scalar(b + 1))
    for m, b in enumerate(bins)
]
scores = matches[0]
for term in matches[1:]:
    scores = g.op("Add", scores, term)
tag = g.slice("input", 64, 80)
tensor = lambda name, n: helper.make_tensor_value_info(name, TensorProto.FLOAT, [n])
graph = helper.make_graph(
    g.nodes,
    "private-window-evidence",
    [tensor("input", 80)],
    [tensor(scores, 32), tensor(tag, 16)],
    g.constants,
)
model = helper.make_model(
    graph, opset_imports=[helper.make_opsetid("", 12)], ir_version=9
)


def f(n):
    return str(out / n)


onnx.save(model, f("model.onnx"))
a = ezkl.PyRunArgs()
a.input_visibility = "hashed/public"
a.output_visibility = "public"
a.param_visibility = "fixed"
a.check_mode = "safe"
a.input_scale = 0
a.param_scale = 0
a.logrows = 13
assert ezkl.gen_settings(f("model.onnx"), f("settings.json"), py_run_args=a)
assert ezkl.compile_circuit(f("model.onnx"), f("model.compiled"), f("settings.json"))
srs = root / "presence/backend/zkdata/public.srs"
approved = json.loads(
    (root / "prototype/artifacts/backend/approved_policy.json").read_text()
)
assert hashlib.sha256(srs.read_bytes()).hexdigest() == approved["hashes"]["srs"]
assert ezkl.setup(f("model.compiled"), f("vk.key"), f("pk.key"), srs_path=str(srs))
