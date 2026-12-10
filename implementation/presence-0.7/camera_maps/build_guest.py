"""Build the pinned RISC Zero 3.1 program from the upstream compatibility kernel and RV32IM GCC."""

import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
HEADS = HERE.parent / "experiments/presence_proof/original_heads"
p = argparse.ArgumentParser(description=__doc__)
for k in ("compiler", "kernel", "r0vm"):
    p.add_argument(k, type=Path)
args = p.parse_args()
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)

    def constant(name, label):
        values = ", ".join(map(str, hashlib.sha256(label.encode()).digest()))
        return f"static const unsigned char {name}[32]={{{values}}};\n"

    (d / "domains.h").write_text(
        constant("domain", "paper-presence/yunet-output-maps/window-v1")
        + constant("output_tag", "risc0.Output")
    )
    subprocess.run(
        [
            args.compiler,
            "-O2",
            "-march=rv32im",
            "-mabi=ilp32",
            "-ffp-contract=off",
            "-fno-strict-aliasing",
            "-DYUNET_OUTPUT_MAPS",
            "-ffunction-sections",
            "-fdata-sections",
            "-nostartfiles",
            "-Wl,--gc-sections",
            "-T",
            HEADS / "guest.ld",
            "-I",
            d,
            HEADS / "boot.S",
            HERE / "syscall.S",
            HERE / "window.c",
            HEADS / "yunet.c",
            "-Wl,--start-group",
            "-lm",
            "-lc",
            "-lgcc",
            "-Wl,--end-group",
            "-o",
            d / "guest",
        ],
        check=True,
    )
    user = (d / "guest").read_bytes()
    kernel = args.kernel.read_bytes()
    if (
        hashlib.sha256(kernel).hexdigest()
        != "7ffd942e4e8babd771094f549ad080cfea8ecb2c05c986e275c011f41979d921"
    ):
        raise ValueError("Expected the upstream RISC Zero 3.1.0 compatibility kernel")
    # ProgramBinary v1, one postcard AbiVersion(V1Compat, "1.0.0") attribute.
    attr = b"\x00\x00\x051.0.0"
    u32 = lambda n: struct.pack("<I", n)
    header = u32(1) + u32(len(attr)) + attr
    binary = HERE / "window.bin"
    binary.write_bytes(
        b"R0BF" + u32(1) + u32(len(header)) + header + u32(len(user)) + user + kernel
    )
    image = subprocess.check_output(
        [args.r0vm, "--elf", binary, "--id"], text=True
    ).strip()
    assert len(bytes.fromhex(image)) == 32
    (HERE / "image-id.txt").write_text(image + "\n")
    print(image)
