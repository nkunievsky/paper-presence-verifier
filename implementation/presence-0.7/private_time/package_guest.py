"""Wrap an RV32IM ELF with the pinned RISC Zero 3.1 compatibility kernel."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

here = Path(__file__).resolve().parent
reference = (here.parent / "camera_maps/window.bin").read_bytes()
assert reference[:4] == b"R0BF"
prefix_len = 12 + struct.unpack_from("<I", reference, 8)[0]
old_size = struct.unpack_from("<I", reference, prefix_len)[0]
kernel = reference[prefix_len+4+old_size:]
assert hashlib.sha256(kernel).hexdigest() == "7ffd942e4e8babd771094f549ad080cfea8ecb2c05c986e275c011f41979d921"
user = Path(sys.argv[1]).read_bytes()
prefix = "merkle-" if "--merkle" in sys.argv[3:] else ""
binary = here / (prefix+"allocation.bin")
binary.write_bytes(reference[:prefix_len] + struct.pack("<I", len(user)) + user + kernel)
image_id = subprocess.check_output([sys.argv[2], "--elf", binary, "--id"], text=True).strip()
assert len(bytes.fromhex(image_id)) == 32
(here/(prefix+"image-id.txt")).write_text(image_id+"\n")
