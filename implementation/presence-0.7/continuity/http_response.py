"""Strict single-response framing with syntax-preserving redaction of private metadata."""

import json
import re
from protocol import MAX_RECV, verdict

STRING = re.compile(rb'"(?:[^"\\\x00-\x1f]|\\.)*"')
HEADER = re.compile(rb"[A-Za-z0-9-]+\Z")


def redact(provider, wire):
    if not 0 < len(wire) <= MAX_RECV:
        raise ValueError("Unsupported response size")
    head, sep, body = wire.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not sep or lines[0] not in (
        b"HTTP/1.1 200 OK",
        b"HTTP/1.1 200",
        b"HTTP/1.1 200 ",
    ):
        status = re.match(rb"HTTP/1\.1 ([0-9]{3})", lines[0])
        raise ValueError(
            "Provider did not return HTTP 200 (status %s)"
            % (status[1].decode() if status else "unknown")
        )
    mask = bytearray(len(wire))  # 1 = header value, 2 = interior of a JSON string
    cursor = len(lines[0]) + 2
    framing = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if (
            not colon
            or not HEADER.fullmatch(name)
            or any(c < 32 or c > 126 for c in value)
        ):
            raise ValueError("Invalid HTTP header")
        name = name.lower()
        if name in (
            b"content-length",
            b"transfer-encoding",
            b"content-encoding",
            b"content-type",
        ):
            if name in framing:
                raise ValueError("Duplicate HTTP framing header")
            framing[name] = value.strip().lower()
        else:
            start = cursor + len(name) + 1
            mask[start : start + len(value)] = bytes([1]) * len(value)
        cursor += len(line) + 2
    if (
        framing.get(b"content-type", b"").split(b";")[0] != b"application/json"
        or framing.get(b"content-encoding", b"identity") != b"identity"
    ):
        raise ValueError("Expected uncompressed JSON")
    offset = len(head) + 4
    if b"transfer-encoding" in framing:
        if framing[b"transfer-encoding"] != b"chunked" or b"content-length" in framing:
            raise ValueError("Unsupported transfer framing")
        indexes = []
        while True:
            end = wire.find(b"\r\n", offset)
            if end < 0 or not re.fullmatch(rb"[a-fA-F0-9]{1,8}", wire[offset:end]):
                raise ValueError("Invalid chunk size")
            n = int(wire[offset:end], 16)
            start = end + 2
            if wire[start + n : start + n + 2] != b"\r\n":
                raise ValueError("Invalid chunk boundary")
            offset = start + n + 2
            if n == 0:
                if offset != len(wire):
                    raise ValueError("Trailing response data")
                break
            indexes.extend(range(start, start + n))
        body = bytes(wire[i] for i in indexes)
    else:
        if (
            b"content-length" in framing
            and framing[b"content-length"] != str(len(body)).encode()
        ):
            raise ValueError("Content-Length mismatch")
        indexes = range(offset, len(wire))

    model = verdict(provider, body)
    public_strings = {
        model,
        "assistant",
        "model",
        "STOP",
        "stop",
        "message",
        "end_turn",
        "text",
        "chat.completion",
    }
    for m in STRING.finditer(body):
        if body[m.end() :].lstrip().startswith(b":"):
            continue
        value = json.loads(m[0])
        if value in public_strings:
            continue
        # Only the Boolean object may appear in the public answer-text field.
        if re.fullmatch(r'\s*\{\s*"same_project"\s*:\s*true\s*\}\s*', value):
            continue
        interior = m[0][1:-1]
        if any(c < 32 or c > 126 or c in (34, 92) for c in interior):
            raise ValueError("Unsupported private response string encoding")
        for i in indexes[m.start() + 1 : m.end() - 1]:
            mask[i] = 2
    public = bytes(126 if m else c for c, m in zip(wire, mask))
    return public, mask, model
