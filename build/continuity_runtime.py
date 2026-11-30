"""Assemble the static browser runtime from locked npm packages and tagged release assets."""
import argparse
import hashlib
import shutil
import subprocess
import tarfile
from pathlib import Path

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("bb_tar",type=Path,help="Official v6.0.0 barretenberg-wasm.tar.gz")
ap.add_argument("g2",type=Path,help="Public Aztec g2.dat")
args=ap.parse_args()
build=Path(__file__).resolve().parent
rt=build.parent/"continuity/runtime"
mods=build/"browser-packages/node_modules"
rt.mkdir(exist_ok=True,parents=True)
for name in ("pyodide.asm.js","pyodide.asm.wasm","pyodide.mjs","python_stdlib.zip","pyodide-lock.json"):
    shutil.copyfile(mods/"pyodide"/name,rt/name)
shutil.copyfile(mods/"@noir-lang/noir_wasm/dist/web/main.mjs",rt/"noir.mjs")
if hashlib.sha256(args.bb_tar.read_bytes()).hexdigest()!="060885d3f62662cd4ea80bef19c7417b6464cb4c207c922b5127177c0b1e0695":
    raise ValueError("Incorrect Barretenberg release")
with tarfile.open(args.bb_tar) as tar:
    (rt/"bb.wasm").write_bytes(tar.extractfile("barretenberg.wasm").read())
if hashlib.sha256(args.g2.read_bytes()).hexdigest()!="01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f":
    raise ValueError("Incorrect verifier CRS")
shutil.copyfile(args.g2,rt/"g2.bin")
subprocess.run([str(build/"node_modules/.bin/esbuild"),str(mods/"@msgpack/msgpack/dist.esm/index.mjs"),"--bundle","--minify","--format=esm","--outfile="+str(rt/"msgpack.mjs")],check=True)
