"""Build the read-only GitHub witness verifier with the Go toolchain on PATH."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

here = Path(__file__).resolve().parent
runtime = here.parents[1] / "continuity/runtime"
env = dict(os.environ, GOOS="js", GOARCH="wasm", CGO_ENABLED="0")
with tempfile.TemporaryDirectory() as tmp:
    # in-toto's Unix permissions probe has a !windows build tag that includes js/wasm.
    # This verifier never writes an in-toto layout. Deny that operation on the browser port.
    build = Path(tmp)
    for name in ("main.go","go.mod","go.sum","github-trusted-root.jsonl"):
        shutil.copyfile(here/name,build/name)
    subprocess.run(["go","mod","vendor"],cwd=build,env=env,check=True)
    probe = build/"vendor/github.com/in-toto/in-toto-golang/in_toto/util_unix.go"
    probe.write_text('package in_toto\nimport "io/fs"\nfunc isWritable(path string) error { return fs.ErrPermission }\n')
    subprocess.run(["go","build","-mod=vendor","-trimpath","-ldflags=-s -w","-o",str(runtime/"witness.wasm"),"."],cwd=build,env=env,check=True)
sdk = Path(subprocess.check_output(["go","env","GOROOT"],env=env,text=True).strip())
shutil.copyfile(sdk/"lib/wasm/wasm_exec.js",runtime/"wasm_exec.js")
