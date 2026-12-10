"""Generate the verifier's own Noir circuit from the chosen policy and public inputs."""

import base64
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile

from toolchain import executable, TOOLS
from http_response import redact
from protocol import MAX_RECV, MAX_SENT, REQUEST_POLICY, require_temperature_model, template

COMMON = Path(__file__).with_name("constraints.nr")
NARGO = executable("nargo", "NARGO")
BB = executable("bb", "BB")


def circuit(statement):
    sizes = statement["sizes"]
    if len(sizes) != 5 or any(
        type(n) is not int or not 0 < n <= MAX_SENT for n in sizes
    ):
        raise ValueError("Invalid proof dimensions")
    k, a, b, ea, eb = sizes
    if not (a <= ea <= 2 * a and b <= eb <= 2 * b):
        raise ValueError("Invalid JSON string dimensions")
    record = statement["session"]["body"]
    provider = record["provider"]
    p = template(provider, statement["model"], record["attempt"], [k, ea, eb], statement["policy"])
    n = sum(map(len, p)) + k + ea + eb
    wire_template = bytes.fromhex(statement["response_template"])
    public, mask, model = redact(provider, wire_template)
    if (
        public != wire_template
        or model != statement["returned_model"]
        or n != record["sent_bytes"]
        or len(public) != record["received_bytes"]
    ):
        raise ValueError(
            "Response, model or request dimensions differ from the attested comparison"
        )
    if statement["policy"] == REQUEST_POLICY:
        require_temperature_model(provider, model)
    lines = [
        COMMON.read_text(),
        f"""
fn main(hashes: pub [[u8; 32]; 4], sent: [u8; {n}], response: [u8; {len(public)}],
        salt_a: [u8; 32], salt_b: [u8; 32], first: [u8; {a}], second: [u8; {b}],
        sent_blind: [u8; 16], recv_blind: [u8; 16]) {{
    assert(opening(salt_a,first) == hashes[0]);
    assert(opening(salt_b,second) == hashes[1]);
    assert(blinded(sent,sent_blind) == hashes[2]);
    assert(blinded(response,recv_blind) == hashes[3]);""",
    ]

    def literal(name, pos, data):
        if data:
            # Only integer literals produced by this verifier enter circuit source.
            lines.append(
                f"{{ let expected: [u8; {len(data)}] = {list(data)}; for i in 0..{len(data)} {{ assert({name}[{pos}+i] == expected[i]); }} }}"
            )

    pos = 0
    for i, prefix in enumerate(p):
        literal("sent", pos, prefix)
        pos += len(prefix)
        if i == 0:
            lines.append(
                f"""for i in 0..{k} {{
                let c = sent[{pos}+i];
                assert(((c>=65)&(c<=90)) | ((c>=97)&(c<=122)) | ((c>=48)&(c<=57)) |
                       (c==45) | (c==46) | (c==95) | (c==61) | (c==43) | (c==47));
            }}"""
            )
            pos += k
        elif i < 3:
            size, source = [(ea, "first"), (eb, "second")][i - 1]
            lines.append(
                f"{{ let mut s = [0u8; {size}]; for i in 0..{size} {{s[i]=sent[{pos}+i];}} json_string({source}, s); }}"
            )
            pos += size
    pos = 0
    for kind, group in itertools.groupby(mask):
        count = sum(1 for _ in group)
        if not kind:
            literal("response", pos, public[pos : pos + count])
        else:
            # Hidden bytes cannot change HTTP framing or introduce a JSON delimiter/escape.
            extra = " & (c != 34) & (c != 92)" if kind == 2 else ""
            lines.append(
                f"for i in 0..{count} {{ let c = response[{pos}+i]; assert((c>=32) & (c<=126){extra}); }}"
            )
        pos += count
    return "\n".join([*lines, "}"])


def run(args, folder):
    p = subprocess.run(args, cwd=folder, capture_output=True)
    if p.returncode:
        # Do not print a witness or prover inputs when reporting failures.
        error = (
            p.stderr.decode(errors="replace")[-1000:]
            if args[1] in ("compile", "write_vk", "verify")
            else ""
        )
        raise ValueError(
            f"{Path(args[0]).name} {args[1]} failed ({p.returncode}). {error}"
        )


def check_tools():
    if (
        subprocess.check_output([NARGO, "--version"]).splitlines()[0]
        != b"nargo version = 1.0.0"
        or subprocess.check_output([BB, "--version"]).strip() != b"6.0.0"
    ):
        raise ValueError("Use Nargo 1.0.0 and Barretenberg 6.0.0")


def compute(statement, witness=None):
    check_tools()
    fields = [
        *statement["source_commitments"],
        statement["session"]["body"]["sent"],
        statement["session"]["body"]["received"],
    ]
    if len(fields) != 4 or any(len(bytes.fromhex(x)) != 32 for x in fields):
        raise ValueError("Expected four SHA-256 digests")
    field_bytes = b"".join(
        bytes(31) + bytes([b]) for x in fields for b in bytes.fromhex(x)
    )
    with tempfile.TemporaryDirectory(prefix="presence-noir-") as temp:
        root = Path(temp)
        (root / "src").mkdir()
        (root / "Nargo.toml").write_text(
            '[package]\nname="continuity"\ntype="bin"\nauthors=[]\n'
        )
        (root / "src/main.nr").write_text(circuit(statement))
        bytecode = "target/continuity.json"
        common = ["-t", "evm"]
        crs = os.environ.get("BB_CRS_PATH") or (
            str(TOOLS / "crs") if (TOOLS / "crs").is_dir() else None
        )
        if crs:
            common.extend(["-c", crs])
        run([NARGO, "compile"], root)
        # Derive the verification key from our own circuit in both modes.
        run([BB, "write_vk", "-b", bytecode, "-o", ".", *common], root)
        if witness is not None:
            values = {**witness, "hashes": [list(bytes.fromhex(x)) for x in fields]}
            (root / "Prover.toml").write_text(
                "\n".join(k + " = " + json.dumps(list(v)) for k, v in values.items())
            )
            run([NARGO, "execute", "comparison"], root)
            run(
                [
                    BB,
                    "prove",
                    "-b",
                    bytecode,
                    "-k",
                    "vk",
                    "-w",
                    "target/comparison.gz",
                    "-o",
                    ".",
                    *common,
                ],
                root,
            )
            if (root / "public_inputs").read_bytes() != field_bytes:
                raise ValueError("Unexpected public inputs from the prover")
        else:
            (root / "proof").write_bytes(
                base64.b64decode(statement["proof"], validate=True)
            )
            (root / "public_inputs").write_bytes(field_bytes)
        run(
            [BB, "verify", "-k", "vk", "-p", "proof", "-i", "public_inputs", *common],
            root,
        )
        return base64.b64encode((root / "proof").read_bytes()).decode()
