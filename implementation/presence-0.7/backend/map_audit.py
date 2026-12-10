"""YuNet output-map commitments and local proving for timestamped camera windows."""

import base64
import hashlib
import os
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import threading

import cv2
import numpy as np
from validator import MODEL, POLICY, prepare_frame

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = hashlib.sha256(b"paper-presence/yunet-output-maps/window-v1").digest()
MAP_POLICY = "camera-minute-3-yunet-output-maps-v1"
OPENING_SIZE = 32 + 3 * (8 + 12600 * 4)
MAX_RECEIPT = 4 * 1024 * 1024
NAMES = [
    f"{kind}_{stride}" for kind in ("cls", "obj", "bbox") for stride in (8, 16, 32)
]
local = threading.local()
prover_lock = threading.Lock()


def frame_bytes(jpeg):
    net = getattr(local, "net", None)
    if net is None:
        if (
            cv2.__version__ != POLICY["opencv"]
            or hashlib.sha256(MODEL.read_bytes()).hexdigest() != POLICY["model_sha256"]
        ):
            raise ValueError("Unexpected YuNet model or inference engine")
        local.net = net = cv2.dnn.readNetFromONNX(str(MODEL))
    rgb, frame, _ = prepare_frame(jpeg)
    height, width = rgb.shape[:2]
    net.setInput(cv2.dnn.blobFromImage(frame))
    outputs = net.forward(NAMES)
    encoded = struct.pack("<II", width, height) + b"".join(
        a.astype("<f4", copy=False).tobytes() for a in outputs
    )
    if len(encoded) != 50408:
        raise ValueError("Unexpected YuNet output dimensions")
    return encoded


def prover_path():
    directory = Path(os.environ.get("PAPER_PRESENCE_TOOLS", ROOT / ".continuity-tools"))
    candidates = [directory / "bin/r0vm"]
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        candidates.append(ROOT / "camera_maps/bin/r0vm")
    candidates.append(shutil.which("r0vm"))
    for tool in candidates:
        if tool and os.access(tool, os.X_OK):
            try:
                version = subprocess.run(
                    [tool, "--version"], capture_output=True, timeout=10
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if (
                version.returncode == 0
                and version.stdout.strip() == b"risc0-r0vm 3.1.0"
            ):
                return tool
    raise ValueError(
        "The camera audit requires r0vm 3.1.0. Put the platform executable in bin/ under the Paper Presence tools directory."
    )


def node_path():
    node = os.environ.get("PAPER_PRESENCE_NODE") or shutil.which("node")
    if not node:
        raise ValueError(
            "The camera proof verifier requires Node.js or the VS Code extension host"
        )
    return node


def prove(opening):
    if len(opening) != OPENING_SIZE:
        raise ValueError("Invalid camera map opening")
    with prover_lock, tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "receipt"
        env = {**os.environ, "RISC0_DEV_MODE": "0", "RISC0_PROVER": "local"}
        result = subprocess.run(
            [
                prover_path(),
                "--elf",
                ROOT / "camera_maps/window.bin",
                "--receipt",
                output,
                "--receipt-kind",
                "composite",
            ],
            input=opening,
            env=env,
            capture_output=True,
            timeout=1800,
        )
        if (
            result.returncode
            or not output.exists()
            or not 0 < output.stat().st_size <= MAX_RECEIPT
        ):
            raise ValueError(
                "Could not prove a qualifying YuNet face in every sampled frame"
            )
        return base64.b64encode(output.read_bytes()).decode("ascii")


def verify(root, encoded):
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_RECEIPT + 2) // 3):
        raise ValueError("Invalid camera proof size")
    proof = base64.b64decode(encoded, validate=True)
    result = subprocess.run(
        [node_path(), ROOT / "camera_maps/verify.mjs", root],
        input=proof,
        env={**os.environ, "ELECTRON_RUN_AS_NODE": "1"},
        capture_output=True,
        timeout=120,
    )
    if result.returncode:
        raise ValueError("Invalid YuNet output-map proof or checkpoint")
