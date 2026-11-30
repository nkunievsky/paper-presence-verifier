"""Package commonly used CRS prefixes and pin longer public download ranges."""
from pathlib import Path
import json, hashlib, sys
source = Path(sys.argv[1])
out = Path(__file__).resolve().parents[1]/'continuity/runtime'
digest = {}
with source.open('rb') as file:
    start=0
    for power in range(16,25):
        end=2**power
        raw=file.read((end-start)*32)
        if len(raw)!=(end-start)*32: raise ValueError("Incomplete CRS")
        digest[str(power)] = hashlib.sha256(raw).hexdigest()
        if power<=20: (out/f'srs-{power}.bin').write_bytes(raw)
        start=end
(out/'srs.json').write_text(json.dumps(digest,indent=2)+'\n')
