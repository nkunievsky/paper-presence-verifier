"""Fit a small integer classifier and compile its fixed policy into Halo2."""

import hashlib
import json
from pathlib import Path
import sys
import ezkl
import numpy as np
import onnx
from onnx import helper, TensorProto


root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "prototype"))
from revisionproof.model import Graph

out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "presence/backend/zkdata"
out.mkdir(exist_ok=True)
if (out / "vk.key").exists():
    raise SystemExit("Already prepared; use a clean output directory for a new policy.")
data = np.load(sys.argv[1])
# skimage lfw_subset contains 100 aligned faces followed by 100 backgrounds.
x = np.array(
    [
        np.uint8(
            im[
                np.ix_([1, 4, 7, 10, 14, 17, 20, 23], [1, 4, 7, 10, 14, 17, 20, 23])
            ].flatten()
            * 255
        )
        // 16
        for im in data
    ],
    dtype=float,
)
y = np.repeat([1, -1], 100)
train = np.arange(200) % 5 != 0
X = np.column_stack([x, np.ones(200)])
w = np.linalg.solve(
    X[train].T @ X[train] + np.diag([20] * 64 + [0]), X[train].T @ y[train]
)
w = np.rint(w * 32).astype(int)
g = Graph()


def score_pixels():
    pixels = g.slice("sample", 0, 64)
    score = g.sum(g.op("Mul", pixels, g.constant(w[:64])))
    return g.op("Greater", score, g.scalar(-w[64]))


before = g.slice("sample", 64, 96)
after = g.slice("sample", 96, 128)
changed = g.op("Less", g.sum(g.cast(g.op("Equal", before, after))), g.scalar(32))
pixels = g.slice("sample", 0, 64)
valid = g.op(
    "And",
    g.op("Equal", g.sum(g.cast(g.op("Less", "sample", g.scalar(0)))), g.scalar(0)),
    g.op(
        "And",
        g.op(
            "Equal",
            g.sum(g.cast(g.op("Greater", "sample", g.scalar(255)))),
            g.scalar(0),
        ),
        g.op(
            "Equal", g.sum(g.cast(g.op("Greater", pixels, g.scalar(15)))), g.scalar(0)
        ),
    ),
)
decision = g.cast(g.op("And", valid, g.op("And", score_pixels(), changed)))
challenge = g.slice("sample", 160, 176)
graph = helper.make_graph(
    g.nodes,
    "sampled-face-and-edit",
    [helper.make_tensor_value_info("sample", TensorProto.FLOAT, [176])],
    [
        helper.make_tensor_value_info(decision, TensorProto.FLOAT, [1]),
        helper.make_tensor_value_info(challenge, TensorProto.FLOAT, [16]),
    ],
    g.constants,
)
model = helper.make_model(
    graph, opset_imports=[helper.make_opsetid("", 12)], ir_version=9
)
onnx.save(model, out / "model.onnx")
args = ezkl.PyRunArgs()
args.input_visibility = "hashed/public"
args.output_visibility = "public"
args.param_visibility = "fixed"
args.check_mode = "safe"
args.input_scale = 0
args.param_scale = 0
args.logrows = 13
args.lookup_range = (-8192, 8192)


def f(n):
    return str(out / n)


assert ezkl.gen_settings(f("model.onnx"), f("settings.json"), py_run_args=args)
assert ezkl.compile_circuit(f("model.onnx"), f("model.compiled"), f("settings.json"))
srs = root / "prototype/artifacts/backend/kzg17.srs"
manifest = json.loads((srs.parent / "approved_policy.json").read_text())
assert hashlib.sha256(srs.read_bytes()).hexdigest() == manifest["hashes"]["srs"]
import shutil

shutil.copyfile(srs, out / "public.srs")
assert ezkl.setup(
    f("model.compiled"), f("vk.key"), f("pk.key"), srs_path=f("public.srs")
)
pred = X[~train] @ w > 0
print(
    "Holdout face hits and background rejections:",
    sum(pred[:20]),
    sum(~pred[20:]),
    flush=True,
)
(out / "classifier.json").write_text(
    json.dumps(
        {
            "weights": w.tolist(),
            "holdout_face_hits": int(sum(pred[:20])),
            "holdout_background_rejections": int(sum(~pred[20:])),
        }
    )
)
