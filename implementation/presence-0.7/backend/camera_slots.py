"""Ordered, blinded commitments for the three-frame camera audit."""

import hashlib
import hmac
import json
import re
import secrets
import struct
from dataclasses import dataclass
from io import BytesIO

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

import map_audit

POLICY = "camera-minute-3-experimental-v1"
ZERO = "00" * 32
FRAMES = 3


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hex32(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Enrollment:
    """Fixed slot context reconstructed from the trusted credential and minute."""

    work: str
    credential: str
    first_minute: int
    minutes: int
    seed: str

    def __post_init__(self):
        if (
            not isinstance(self.work, str)
            or not 1 <= len(self.work) <= 128
            or not hex32(self.credential)
            or not hex32(self.seed)
            or type(self.first_minute) is not int
            or not 0 <= self.first_minute <= 100_000_000
            or type(self.minutes) is not int
            or not 1 <= self.minutes <= 1440
        ):
            raise ValueError("Invalid camera audit enrollment")

    @property
    def id(self):
        return sha(canonical([POLICY, vars(self)]))

    def offset(self, minute):
        if (
            type(minute) is not int
            or not self.first_minute <= minute < self.first_minute + self.minutes
        ):
            raise ValueError("Minute outside the enrolled schedule")
        # Rejection sampling gives 50 equally likely starting seconds, leaving
        # time for the next two frames and checkpoint submission.
        message = canonical([POLICY, self.credential, minute])
        for counter in range(256):
            data = hmac.digest(
                bytes.fromhex(self.seed), message + bytes([counter]), "sha256"
            )
            for byte in data:
                if byte < 250:
                    return byte % 50
        raise ValueError("Unable to derive capture offset")


def canonical_pixels(jpeg):
    with Image.open(BytesIO(jpeg), formats=["JPEG"]) as image:
        if not (160 <= image.width <= 1280 and 120 <= image.height <= 960):
            raise ValueError("Invalid camera frame dimensions")
        gray = image.convert("L").resize((32, 16), Image.Resampling.BOX)
        return (
            gray.crop((0, 0, 16, 16)).tobytes() + gray.crop((16, 0, 32, 16)).tobytes()
        )


def context(enrollment, minute, previous, times, policy=POLICY):
    if policy not in (POLICY, map_audit.MAP_POLICY):
        raise ValueError("Unrecognized camera checkpoint policy")
    offset = enrollment.offset(minute) * 1000
    if (
        not hex32(previous)
        or len(times) != FRAMES
        or any(type(t) is not int for t in times)
        or not offset <= times[0] <= offset + 2000
        or not all(650 <= b - a <= 2500 for a, b in zip(times, times[1:]))
    ):
        raise ValueError("Frames do not cover the scheduled three-frame window")
    return {
        "policy": policy,
        "enrollment": enrollment.id,
        "minute": minute,
        "previous": previous,
        "times_ms": list(times),
    }


def seal(enrollment, signer, previous, minute, captures, key, policy=POLICY):
    if signer.public_key().public_bytes_raw().hex() != enrollment.credential:
        raise ValueError("Camera signing key differs from enrolled credential")
    times = [t for t, _ in captures]
    header = context(enrollment, minute, previous, times, policy)
    salt = secrets.token_bytes(32)
    encode = (
        map_audit.frame_bytes if policy == map_audit.MAP_POLICY else canonical_pixels
    )
    frames = [encode(jpeg) for _, jpeg in captures]
    # Bind the full submitted images too. The experimental classifier evaluates
    # canonical pixels, and the conversion from JPEG is outside the circuit.
    original = b"".join(struct.pack(">I", len(jpeg)) + jpeg for _, jpeg in captures)
    header["jpeg_commitment"] = sha(salt + original)
    ctx = hashlib.sha256(canonical(header)).digest()
    opening = salt + b"".join(frames)
    body = dict(
        header,
        commitment=sha(
            (map_audit.DOMAIN if policy == map_audit.MAP_POLICY else ctx) + opening
        ),
    )
    entry = {"body": body, "signature": signer.sign(canonical(body)).hex()}
    nonce = secrets.token_bytes(12)
    return entry, nonce + AESGCM(key).encrypt(
        nonce, opening + original, canonical(entry)
    )


def open_map_window(entry, ciphertext, key):
    raw = AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], canonical(entry))
    opening, originals = raw[: map_audit.OPENING_SIZE], raw[map_audit.OPENING_SIZE :]
    body = entry["body"]
    if (
        body["policy"] != map_audit.MAP_POLICY
        or len(opening) != map_audit.OPENING_SIZE
        or sha(map_audit.DOMAIN + opening) != body["commitment"]
        or sha(opening[:32] + originals) != body["jpeg_commitment"]
    ):
        raise ValueError("Camera output maps differ from their checkpoint")
    return opening


def open_window(entry, ciphertext, key):
    raw = AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], canonical(entry))
    opening, original = raw[: 32 + FRAMES * 512], raw[32 + FRAMES * 512 :]
    header = dict(entry["body"])
    claimed = header.pop("commitment")
    ctx = hashlib.sha256(canonical(header)).digest()
    if (
        sha(ctx + opening) != claimed
        or sha(opening[:32] + original) != header["jpeg_commitment"]
    ):
        raise ValueError("Camera evidence differs from checkpoint")
    frames = [opening[i : i + 512] for i in range(32, len(opening), 512)]
    at = 0
    for pixels in frames:
        if at + 4 > len(original):
            raise ValueError("Missing archived JPEG")
        size = int.from_bytes(original[at : at + 4], "big")
        at += 4
        if (
            not 0 < size <= 512000
            or at + size > len(original)
            or canonical_pixels(original[at : at + size]) != pixels
        ):
            raise ValueError("Archived image differs from classifier input")
        at += size
    if len(frames) != FRAMES or at != len(original):
        raise ValueError("Incorrect number of archived camera frames")
    return ctx, opening[:32], frames


def verify_entry(enrollment, minute, previous, entry, policy=POLICY):
    b = entry["body"]
    header = context(enrollment, minute, previous, b["times_ms"], policy)
    if (
        not hex32(b["commitment"])
        or not hex32(b["jpeg_commitment"])
        or b
        != dict(
            header, commitment=b["commitment"], jpeg_commitment=b["jpeg_commitment"]
        )
    ):
        raise ValueError("Camera checkpoint has wrong sequence, policy or enrollment")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(enrollment.credential)).verify(
            bytes.fromhex(entry["signature"]), canonical(b)
        )
    except (InvalidSignature, ValueError) as e:
        raise ValueError("Invalid camera checkpoint signature") from e
