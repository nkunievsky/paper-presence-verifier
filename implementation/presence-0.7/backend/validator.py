"""Local face localization and passive RGB presentation-attack screening."""
import io
import hashlib
from pathlib import Path
import threading

import cv2
import numpy as np
from PIL import Image

LEGACY_POLICY = {
    "id": "face-presence-v1",
    "detector": "OpenCV Haar frontal face",
    "opencv": "4.11.0",
    "requires": "exactly one face at least 64 pixels wide",
    "liveness": False,
    "identity_verified": False,
    "sample_gap_limit_seconds": 2.5,
    "accounting": "whole seconds inside a run of qualifying samples",
}

MODEL = Path(__file__).with_name("models") / "face_detection_yunet_2023mar.onnx"
FACE_ONLY_POLICY = {**LEGACY_POLICY,
    "id": "face-presence-v2",
    "detector": "OpenCV YuNet 2023mar",
    "model_sha256": "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    "requires": "exactly one detected face with width and height at least 64 source pixels",
    "score_threshold": 0.9, "nms_threshold": 0.3, "top_k": 5000,
    "preprocessing": "RGB to BGR; fit within 320x320 preserving aspect ratio; INTER_AREA resize; black padding right and bottom",
}


PAD_MODEL = MODEL.with_name("anti-spoof-mn3.onnx")
SINGLE_FACE_PAD = {**FACE_ONLY_POLICY,
    "id": "face-pad-mn3-window-v1",
    "liveness": "passive RGB presentation-attack screening",
    "pad_model_sha256": "c4c99af04603b62d7e44f6f4daeb33e0daeccc696008c0b1d62f6f5cebbb3262",
    "pad_input": "clipped YuNet face rectangle, RGB 128x128 bilinear, channel normalization per Open Model Zoo",
    "min_real_score": 0.80, "max_spoof_real_score": 0.20, "window_frames": 3, "repeat_history_frames": 32,
    "window_rule": "one qualifying face and real score >= threshold per sample, no face crop repeated in recent session history",
    "capture_attested": False, "pad_inference_zk": False,
}


POLICY = {**SINGLE_FACE_PAD,
    "id": "face-pad-mn3-window-v2",
    "requires": "at least one detected face with width and height at least 64 source pixels",
    "window_rule": "highest valid real score among qualifying crops, first in detector order on ties; same threshold and repeat check on the selected crop",
}
PAD_POLICIES = {p["id"]: p for p in (SINGLE_FACE_PAD, POLICY)}

MIXED_PAD = "face-pad-mn3-window-v1-and-v2"

def pad_coverage(policies):
    parts = [item for item in policies if item["policy"] in PAD_POLICIES.values() and item["credited_seconds"]]
    ids = {item["policy"]["id"] for item in parts}
    return (MIXED_PAD if len(ids)>1 else next(iter(ids), POLICY["id"]),
            sum(item["credited_seconds"] for item in parts))


def prepare_frame(raw):
    """Decode and preprocess identically for native recording and committed maps."""
    if not 0 < len(raw) <= 512_000:
        raise ValueError("Frame must be at most 512 KB")
    try:
        with Image.open(io.BytesIO(raw), formats=["JPEG"]) as img:
            if img.format != "JPEG" or not (160 <= img.width <= 1280 and 120 <= img.height <= 960):
                raise ValueError("Expected a JPEG between 160x120 and 1280x960")
            rgb = np.array(img.convert("RGB"))
    except (OSError, Image.DecompressionBombError) as e:
        raise ValueError("Invalid or oversized JPEG frame") from e
    height, width = rgb.shape[:2]
    scale = 320 / max(width, height)
    resized = cv2.resize(cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR),
        (round(width * scale), round(height * scale)), interpolation=cv2.INTER_AREA)
    frame = np.zeros((320, 320, 3), dtype=np.uint8)
    frame[:resized.shape[0], :resized.shape[1]] = resized
    return rgb, frame, scale


def screen_window(samples):
    """One outcome for a complete rolling window of server-computed measurements."""
    if any(score is None for score, _ in samples):
        return "inconclusive", "A readable face is needed in every sample"
    if any(repeated for _, repeated in samples):
        return "rejected", "Repeated face image in camera samples"
    if any(score <= POLICY["max_spoof_real_score"] for score, _ in samples):
        return "rejected", "Presentation check detected a possible photo or replay"
    if all(score >= POLICY["min_real_score"] for score, _ in samples):
        return "passed", "Passive liveness check passed"
    return "inconclusive", "Liveness unclear; use even lighting and face the camera"


class FaceValidator:
    def __init__(self):
        if cv2.__version__ != POLICY["opencv"]:
            raise RuntimeError("Install the pinned OpenCV version from requirements.txt")
        if hashlib.sha256(MODEL.read_bytes()).hexdigest() != POLICY["model_sha256"]:
            raise RuntimeError("Bundled face detector checksum does not match the approved policy")
        self.detector = cv2.FaceDetectorYN.create(str(MODEL), "", (320, 320),
            POLICY["score_threshold"], POLICY["nms_threshold"], POLICY["top_k"])
        if hashlib.sha256(PAD_MODEL.read_bytes()).hexdigest() != POLICY["pad_model_sha256"]:
            raise RuntimeError("Bundled anti-spoofing model checksum does not match the approved policy")
        self.pad = cv2.dnn.readNetFromONNX(str(PAD_MODEL))
        self.lock = threading.Lock()

    def validate(self, raw):
        rgb, frame, scale = prepare_frame(raw)
        height, width = rgb.shape[:2]
        with self.lock:
            _, faces = self.detector.detect(frame)
        boxes = [] if faces is None else [f[:4] / scale for f in faces
                 if float(f[2]) / scale >= 64 and float(f[3]) / scale >= 64]
        count = len(boxes)
        pad_score = fingerprint = None
        for x, y, w, h in boxes:
            left, top = max(0, int(x)), max(0, int(y))
            right, bottom = min(width, int(np.ceil(x+w))), min(height, int(np.ceil(y+h)))
            if right > left and bottom > top:
                patch = cv2.resize(rgb[top:bottom, left:right], (128, 128), interpolation=cv2.INTER_LINEAR)
                normalized = ((patch.astype(np.float32) - np.float32([151.2405, 119.5950, 107.8395]))
                              / np.float32([63.0105, 56.4570, 55.0035]))
                with self.lock:
                    self.pad.setInput(cv2.dnn.blobFromImage(normalized))
                    real = float(self.pad.forward().reshape(2)[0])
                if np.isfinite(real) and 0 <= real <= 1 and (pad_score is None or real > pad_score):
                    pad_score = real
                    fingerprint = hashlib.sha256(patch.tobytes()).digest()
        return {"present": count > 0, "face_count": count,
                "pad_score": pad_score, "fingerprint": fingerprint,
                "reason": "Face detected" if count == 1 else
                ("No face detected" if count == 0 else "Multiple faces detected")}
