"""Merkle commitment to the credited seconds in one privately timestamped minute."""

import hashlib

CHECKPOINT = "utc-second-sha256-merkle-audit-v1"
POLICY = "private-utc-seconds-merkle-noir-v2"


SAMPLED_POLICY = "private-utc-seconds-sampled-v3"


def checkpoint_root(markers, offsets, recording):
    if (
        not 1 <= len(markers) == len(offsets) <= 60
        or offsets != sorted(set(offsets))
        or offsets[0] < 0
        or offsets[-1] >= 60
    ):
        raise ValueError("Invalid Merkle checkpoint offsets")
    capture = bytes.fromhex(recording)
    by_offset = dict(zip(offsets, markers))
    nodes = [
        hashlib.sha256(
            b"\x03" + bytes.fromhex(by_offset[i]) if i in by_offset else b"\x04" + capture + bytes([i])
        ).digest()
        for i in range(64)
    ]
    while len(nodes) > 1:
        nodes = [
            hashlib.sha256(b"\x05" + left + right).digest()
            for left, right in zip(nodes[::2], nodes[1::2])
        ]
    return nodes[0]
