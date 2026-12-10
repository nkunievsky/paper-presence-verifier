"""A deliberately limited fixed classifier, with byte validation inside ONNX.

This is an illustrative rule, not a trained semantic model or an effort detector.
Its whole input-to-decision computation is exported, including input validation.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import hashlib
import json
import secrets

MAX_BYTES = 192
MAGIC = [82, 86, 48, 49]  # RV01
SALT_BYTES = 32
TEXT_OFFSET = len(MAGIC) + 1
INPUT_SIZE = TEXT_OFFSET + MAX_BYTES + SALT_BYTES
LETTER_THRESHOLD = 12
POLICY = {
    "name": "illustrative-ascii-revision-classifier-v1",
    "max_bytes": MAX_BYTES,
    "encoding": "ASCII, exact bytes, explicit length, zero padding",
    "input_layout": "RV01[4], length[1], text[192], random_salt[32]",
    "alphabet": "ASCII letters case-folded inside the circuit",
    "decision": "letter_histogram_L1>=12 OR digit_histogram_L1>=1 OR not_presence_changes",
    "output": ["valid_input_bit", "classification_bit"],
    "integer_scale": 0,
    "scientific_validation": "none; hand-written demonstration classifier",
}


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def encode(text: str, salt: bytes | None = None) -> list[int]:
    raw = text.encode("ascii")
    if not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError(f"Text must contain 1 to {MAX_BYTES} ASCII bytes; no truncation")
    if any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in raw):
        raise ValueError("Only printable ASCII, tab, LF, and CR are supported")
    salt = secrets.token_bytes(SALT_BYTES) if salt is None else salt
    if len(salt) != SALT_BYTES:
        raise ValueError("Salt must contain 32 bytes")
    return MAGIC + [len(raw)] + list(raw) + [0] * (MAX_BYTES - len(raw)) + list(salt)


def valid_encoding(values):
    if len(values) != INPUT_SIZE:
        return False
    if any(not isinstance(x, (int, float)) or not float(x).is_integer()
           or not 0 <= x <= 255 for x in values):
        return False
    if list(values[:4]) != MAGIC:
        return False
    size = int(values[4])
    if not 1 <= size <= MAX_BYTES:
        return False
    text = values[TEXT_OFFSET:TEXT_OFFSET + MAX_BYTES]
    return (all(c in (9, 10, 13) or 32 <= c <= 126 for c in text[:size])
            and all(c == 0 for c in text[size:]))


def reference(a, b):
    """Independent integer reference, returning exact public graph outputs."""
    if not valid_encoding(a) or not valid_encoding(b):
        return [0, 0]
    def features(x):
        s = bytes(int(v) for v in x[TEXT_OFFSET:TEXT_OFFSET + int(x[4])]).decode("ascii").lower()
        s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
        return Counter(s), int(" not " in " " + s + " ")
    ca, na = features(a)
    cb, nb = features(b)
    letters = sum(abs(ca[c] - cb[c]) for c in "abcdefghijklmnopqrstuvwxyz")
    digits = sum(abs(ca[c] - cb[c]) for c in "0123456789")
    return [1, int(letters >= LETTER_THRESHOLD or digits >= 1 or na != nb)]


class Graph:
    def __init__(self):
        self.nodes, self.constants = [], []
        self.counter = 0

    def name(self, stem):
        self.counter += 1
        return f"{stem}_{self.counter}"

    def constant(self, values, dtype=None):
        import numpy as np
        from onnx import numpy_helper
        name = self.name("constant")
        self.constants.append(numpy_helper.from_array(np.asarray(values, dtype=dtype or np.float32), name))
        return name

    def op(self, kind, *inputs, **attrs):
        from onnx import helper
        name = self.name(kind.lower())
        self.nodes.append(helper.make_node(kind, list(inputs), [name], **attrs))
        return name

    def scalar(self, x):
        return self.constant([x])

    def slice(self, x, start, end):
        import numpy as np
        return self.op("Slice", x, self.constant([start], np.int64),
                       self.constant([end], np.int64), self.constant([0], np.int64))

    def cast(self, x):
        from onnx import TensorProto
        return self.op("Cast", x, to=TensorProto.FLOAT)

    def sum(self, x, axis=0, keepdims=1):
        return self.op("ReduceSum", x, axes=[axis], keepdims=keepdims)


def build_model(path: Path):
    """ONNX opset 12; constants are fixed by the compiled circuit/VK."""
    import numpy as np
    import onnx
    from onnx import helper, TensorProto
    g = Graph()
    zero, one = g.scalar(0), g.scalar(1)

    def eq(x, y):
        return g.op("Equal", x, y)

    def any_bad(x):
        return g.op("Greater", g.sum(g.cast(x)), zero)

    def branch(x):
        # Whole input includes nonce bytes: all scalars are range-constrained.
        outside = g.op("Or", g.op("Less", x, zero), g.op("Greater", x, g.scalar(255)))
        bad_range = any_bad(outside)
        magic = g.slice(x, 0, 4)
        good_magic = eq(g.sum(g.cast(eq(magic, g.constant(MAGIC)))), g.scalar(4))
        length = g.slice(x, 4, 5)
        good_length = g.op("And", g.op("Greater", length, zero),
                           g.op("Less", length, g.scalar(MAX_BYTES + 1)))
        text = g.slice(x, TEXT_OFFSET, TEXT_OFFSET + MAX_BYTES)
        active = g.op("Less", g.constant(np.arange(MAX_BYTES)), length)
        printable = g.op("And", g.op("Greater", text, g.scalar(31)),
                         g.op("Less", text, g.scalar(127)))
        whitespace = g.op("Or", eq(text, g.scalar(9)),
                          g.op("Or", eq(text, g.scalar(10)), eq(text, g.scalar(13))))
        acceptable = g.op("Or", printable, whitespace)
        good_positions = g.op("Where", active, acceptable, eq(text, zero))
        good_text = eq(g.sum(g.cast(good_positions)), g.scalar(MAX_BYTES))
        valid = g.op("And", g.op("Not", bad_range),
                     g.op("And", good_magic, g.op("And", good_length, good_text)))

        upper = g.op("And", g.op("Greater", text, g.scalar(64)),
                     g.op("Less", text, g.scalar(91)))
        lower = g.op("Where", upper, g.op("Add", text, g.scalar(32)), text)
        matrix = g.op("Unsqueeze", lower, axes=[1])
        alphabet = g.constant(np.array([ord(c) for c in "abcdefghijklmnopqrstuvwxyz0123456789"])[None, :])
        histogram = g.sum(g.cast(eq(matrix, alphabet)), axis=0, keepdims=0)

        # Replace padding/control whitespace by spaces; test exact ' not '.
        spaced = g.op("Where", g.op("Less", lower, g.scalar(32)), g.scalar(32), lower)
        padded = g.op("Concat", g.scalar(32), spaced, g.scalar(32), axis=0)
        window_count = MAX_BYTES - 2
        differences = None
        for offset, char in enumerate(" not "):
            part = g.slice(padded, offset, offset + window_count)
            d = g.cast(eq(part, g.scalar(ord(char))))
            differences = d if differences is None else g.op("Add", differences, d)
        matches = g.cast(eq(differences, g.scalar(5)))
        not_present = g.cast(g.op("Greater", g.sum(matches), zero))
        return valid, histogram, not_present

    va, ha, na = branch("draft_a")
    vb, hb, nb = branch("draft_b")
    distance = g.op("Abs", g.op("Sub", ha, hb))
    letter_change = g.op("Greater", g.sum(g.slice(distance, 0, 26)), g.scalar(LETTER_THRESHOLD - 1))
    digit_change = g.op("Greater", g.sum(g.slice(distance, 26, 36)), zero)
    negation_change = g.op("Greater", g.op("Abs", g.op("Sub", na, nb)), zero)
    valid = g.op("And", va, vb)
    decision = g.op("And", valid, g.op("Or", letter_change, g.op("Or", digit_change, negation_change)))
    output = g.op("Concat", g.cast(valid), g.cast(decision), axis=0)
    graph = helper.make_graph(g.nodes, "fixed_private_revision_classifier",
                              [helper.make_tensor_value_info(n, TensorProto.FLOAT, [INPUT_SIZE])
                               for n in ("draft_a", "draft_b")],
                              [helper.make_tensor_value_info(output, TensorProto.FLOAT, [2])],
                              initializer=g.constants)
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 12)],
                              producer_name="revisionproof-research", ir_version=8)
    onnx.checker.check_model(model)
    path.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(model, path)
    return model
