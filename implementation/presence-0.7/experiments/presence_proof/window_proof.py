"""Prove or verify a scheduled private three-frame experimental screening window."""

import base64
import hashlib
import sys

from experiment import HERE, ROOT, circuit_source, run_circuit

sys.path.insert(0, str(ROOT / "backend"))
from camera_slots import POLICY, canonical, open_window


def source():
    return circuit_source().split("fn main(")[0] + (HERE / "window.nr").read_text()


def window_proof(entry, proof=None, *, ciphertext=None, key=None, export_key=None):
    header = dict(entry["body"])
    root = bytes.fromhex(header.pop("commitment"))
    ctx = hashlib.sha256(canonical(header)).digest()
    public = b"".join(bytes(31) + bytes([b]) for b in ctx + root)
    params = None
    if ciphertext is not None:
        _, salt, frames = open_window(entry, ciphertext, key)
        params = dict(
            context=list(ctx),
            recording=list(root),
            blind=list(salt),
            frames=[list(frame) for frame in frames],
        )
    raw = run_circuit(
        source(),
        POLICY,
        "window_key",
        public,
        {"proof": proof},
        params,
        export_key=export_key,
    )
    return base64.b64encode(raw).decode("ascii")
