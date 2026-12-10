"""The v2 sampled-time policy uses Chia's single-proof class-group Wesolowski VDF."""

import base64
import hashlib

POLICY = "pp-sampled-time-chiavdf-150m-1pct-95-v2"
STEPS = 150_000_000
BITS = 1024
GENERATOR = bytes([8]) + bytes(99)
FORM_BYTES = 100


def library():
    try:
        import chiavdf
    except ImportError as exc:
        raise ValueError(
            "The sampled time audit requires chiavdf==1.2.4 in the Paper Presence Python environment."
        ) from exc
    return chiavdf


def solve(challenge):
    raw = library().prove(challenge, GENERATOR, BITS, STEPS, "")
    return {"steps": STEPS, "proof": base64.b64encode(raw).decode("ascii")}


def checked_seed(challenge, receipt):
    if (
        type(challenge) is not bytes
        or len(challenge) != 32
        or not isinstance(receipt, dict)
        or set(receipt) != {"steps", "proof"}
        or type(receipt["steps"]) is not int
        or receipt["steps"] != STEPS
        or not isinstance(receipt["proof"], str)
        or len(receipt["proof"]) != 268
    ):
        raise ValueError("Invalid allocation puzzle parameters")
    raw = base64.b64decode(receipt["proof"], validate=True)
    if (
        len(raw) != 2 * FORM_BYTES
        or base64.b64encode(raw).decode("ascii") != receipt["proof"]
    ):
        raise ValueError("Invalid allocation puzzle encoding")
    output, proof = raw[:FORM_BYTES], raw[FORM_BYTES:]
    vdf = library()
    disc = vdf.create_discriminant(challenge, BITS)
    try:
        if not vdf.verify_wesolowski(disc, GENERATOR, output, proof, STEPS):
            raise ValueError("Incorrect allocation puzzle proof")
        # Derive the draw from the unique reduced output form. Proof bytes and alternate
        # serializations of a form must never provide additional choices of draw.
        a_bytes, b_bytes = vdf.bqfc_deserialize(disc, output, True)

        def coefficient(encoded):
            magnitude = int.from_bytes(encoded[1:], "big")
            return -magnitude if encoded[0] else magnitude

        a, b = coefficient(a_bytes), coefficient(b_bytes)
        if a <= 0:
            raise ValueError("Invalid class-group output")
        c, remainder = divmod(b * b - int(disc, 0), 4 * a)
        if remainder or not abs(b) <= a <= c or ((a == c or abs(b) == a) and b < 0):
            raise ValueError("Unreduced class-group output")
    except (RuntimeError, IndexError, OverflowError) as exc:
        raise ValueError("Invalid allocation puzzle proof") from exc
    encoded = a.to_bytes(128, "big") + b.to_bytes(128, "big", signed=True)
    return hashlib.sha256(
        b"Paper Presence/allocation draw/v2\0" + challenge + encoded
    ).digest()
