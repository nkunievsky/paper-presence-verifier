"""Generate and check fixed-key private 16-window SWELL smoothing proofs."""

import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import struct
import subprocess
import tempfile

from swell import CHUNK, DATA, MODEL, Q, context, infer, rounded, run_modes

VK_HASH = "f2d9cac4f712c14344d28cd944278100962ee82daabbc36a0fad3f5579d16354"


def tool(name):
    root = Path(
        os.environ.get("PAPER_PRESENCE_TOOLS", DATA.parents[1] / ".continuity-tools")
    )
    path = root / "bin" / name
    if path.is_file():
        return str(path)
    if (
        platform.system() == "Darwin"
        and platform.machine() == "arm64"
        and (DATA / "bin" / name).is_file()
    ):
        return str(DATA / "bin" / name)
    path = shutil.which(name)
    if not path:
        raise ValueError(
            f"Private proof verification needs {name}. Set paperPresence.continuityToolsPath to the supported toolchain."
        )
    return path


def run(command, cwd):
    proc = subprocess.run(command, cwd=cwd, capture_output=True)
    if proc.returncode:
        # Never include the witness or its temporary input in the error.
        raise ValueError(
            f"Proof tool {Path(command[0]).name} {command[1]} failed (exit {proc.returncode})"
        )


def edge(salt, f, v, subtotal):
    return hashlib.sha256(salt + struct.pack(">IIQ", f, v, subtotal)).digest()


def public(p, r, i, modes, item):
    block = modes[i : i + CHUNK]
    end = i + len(block)
    raw = [
        context(p, r, i),
        *(bytes.fromhex(item[k]) for k in ("commitment", "left", "right")),
    ]
    if any(len(x) != 32 for x in raw):
        raise ValueError("Invalid SWELL hash")
    return dict(zip(("context", "commitment", "left", "right"), map(list, raw))) | dict(
        modes=block + [3] * (CHUNK - len(block)),
        continues=end < len(modes) and modes[end] == 0,
        first=i == 0,
        last=end == len(modes),
        ms=r["estimated_active_ms"] if end == len(modes) else 0,
    )


def execute(inputs, item, witness=None, *, circuit_data=DATA, vk_hash=VK_HASH):
    if hashlib.sha256((circuit_data / "vk.key").read_bytes()).hexdigest() != vk_hash:
        raise ValueError("Invalid installed circuit verification key")
    fields = []
    for v in inputs.values():
        fields.extend(v if isinstance(v, list) else [v])
    expected = b"".join(int(v).to_bytes(32, "big") for v in fields)
    with tempfile.TemporaryDirectory(prefix="presence-swell-") as name:
        root = Path(name)
        opts = ["-t", "evm"]
        crs = os.environ.get("BB_CRS_PATH") or str(
            Path(
                os.environ.get(
                    "PAPER_PRESENCE_TOOLS", DATA.parents[1] / ".continuity-tools"
                )
            )
            / "crs"
        )
        if Path(crs).is_dir():
            opts += ["-c", crs]
        elif (DATA / "crs").is_dir():
            # bb creates a lock file alongside the SRS. Keep installed resources read-only.
            (root / "crs").mkdir()
            for f in (DATA / "crs").glob("*.dat"):
                (root / "crs" / f.name).symlink_to(f)
            opts += ["-c", str(root / "crs")]
        bb = tool("bb")
        if witness is not None:
            (root / "src").mkdir()
            (root / "Nargo.toml").write_text(
                '[package]\nname="swell"\ntype="bin"\nauthors=[]\n'
            )
            (root / "src/main.nr").write_bytes((circuit_data / "main.nr").read_bytes())
            vals = {**inputs, **witness}
            (root / "Prover.toml").write_text(
                "\n".join(k + " = " + json.dumps(v) for k, v in vals.items())
            )
            run([tool("nargo"), "execute", "swell"], root)
            run(
                [
                    bb,
                    "prove",
                    "-b",
                    "target/swell.json",
                    "-k",
                    str(circuit_data / "vk.key"),
                    "-w",
                    "target/swell.gz",
                    "-o",
                    ".",
                    *opts,
                ],
                root,
            )
            if (root / "public_inputs").read_bytes() != expected:
                raise ValueError(
                    "Prover public inputs differ from this allocation"
                )
            item["proof"] = base64.b64encode((root / "proof").read_bytes()).decode()
        else:
            proof = base64.b64decode(item["proof"], validate=True)
            if not 0 < len(proof) <= 65536:
                raise ValueError("Invalid private proof length")
            (root / "proof").write_bytes(proof)
            (root / "public_inputs").write_bytes(expected)
        run(
            [
                bb,
                "verify",
                "-k",
                str(circuit_data / "vk.key"),
                "-p",
                "proof",
                "-i",
                "public_inputs",
                *opts,
            ],
            root,
        )


def prove(p, r, counts):
    modes = run_modes(r["runs"], p["credited_seconds"])
    fs, vs = infer(counts, modes)
    ls = secrets.token_bytes(32)
    subtotal = 0
    for i in range(0, len(modes), CHUNK):
        end = min(i + CHUNK, len(modes))
        rows = counts[i:end] + [[0] * 4] * (CHUNK - end + i)
        salt, rs = secrets.token_bytes(32), secrets.token_bytes(32)
        prev = fs[i - 1] if i else 0
        nxt = vs[end] if end < len(vs) else 0
        after = subtotal + sum(vs[i:end])
        item = dict(
            commitment=hashlib.sha256(
                context(p, r, i) + salt + b"".join(map(bytes, rows))
            ).hexdigest(),
            left=edge(ls, prev, vs[i], subtotal).hex(),
            right=edge(rs, fs[end - 1], nxt, after).hex(),
        )
        execute(
            public(p, r, i, modes, item),
            item,
            dict(
                counts=rows,
                salt=list(salt),
                ls=list(ls),
                rs=list(rs),
                prev=prev,
                next=nxt,
                subtotal=subtotal,
            ),
        )
        r["proofs"].append(item)
        ls, subtotal = rs, after
    return r


def verify(p, r):
    modes = run_modes(r["runs"], p["credited_seconds"])
    ms = r["estimated_active_ms"]
    if (
        r["model"] != MODEL
        or r["modeled_seconds"] != 30 * len(modes)
        or type(r["session_starts"]) != int
        or r["session_starts"] != modes.count(1)
        or (
            ms is not None
            if not modes
            else type(ms) != int or not 0 <= ms <= 30000 * len(modes)
        )
        or len(r["proofs"]) != (len(modes) + CHUNK - 1) // CHUNK
    ):
        raise ValueError("Invalid SWELL totals or missing proof")
    for j, item in enumerate(r["proofs"]):
        if j and item["left"] != r["proofs"][j - 1]["right"]:
            raise ValueError("Disconnected SWELL inference chunks")
        execute(public(p, r, j * CHUNK, modes, item), item)
