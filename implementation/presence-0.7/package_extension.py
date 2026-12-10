"""Build a private VSIX from an explicit source allowlist; no npm/runtime bundling."""
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
metadata = json.loads((ROOT / "extension" / "package.json").read_text())
out = ROOT / "dist"
out.mkdir(exist_ok=True)
target = out / f"paper-presence-{metadata['version']}.vsix"
ns = "http://schemas.microsoft.com/developer/vsx-schema/2011"
ET.register_namespace("", ns)
def element(parent, tag, attrs=None, text=None):
    node = ET.SubElement(parent, "{" + ns + "}" + tag, attrs or {})
    node.text = text
    return node
manifest = ET.Element("{" + ns + "}PackageManifest", {"Version": "2.0.0"})
meta = element(manifest, "Metadata")
element(meta, "Identity", {"Language": "en-US", "Id": metadata["name"], "Version": metadata["version"], "Publisher": metadata["publisher"]})
element(meta, "DisplayName", text=metadata["displayName"])
element(meta, "Description", {"{http://www.w3.org/XML/1998/namespace}space": "preserve"}, metadata["description"])
element(meta, "Categories", text="Other")
props = element(meta, "Properties")
for key, value in {"Microsoft.VisualStudio.Code.Engine": metadata["engines"]["vscode"],
                   "Microsoft.VisualStudio.Code.ExtensionKind": "ui",
                   "Microsoft.VisualStudio.Code.PreRelease": "false"}.items():
    element(props, "Property", {"Id": key, "Value": value})
installation = element(manifest, "Installation")
element(installation, "InstallationTarget", {"Id": "Microsoft.VisualStudio.Code"})
element(manifest, "Dependencies")
assets = element(manifest, "Assets")
element(assets, "Asset", {"Type": "Microsoft.VisualStudio.Code.Manifest", "Path": "extension/package.json", "Addressable": "true"})
element(assets, "Asset", {"Type": "Microsoft.VisualStudio.Services.Content.Details", "Path": "extension/README.md", "Addressable": "true"})
types = b'<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="vsixmanifest" ContentType="text/xml"/><Default Extension="js" ContentType="application/javascript"/><Default Extension="md" ContentType="text/markdown"/><Default Extension="py" ContentType="text/plain"/><Default Extension="txt" ContentType="text/plain"/><Default Extension="html" ContentType="text/html"/><Default Extension="css" ContentType="text/css"/></Types>'
types = types.replace(b'</Types>', b'<Default Extension="svg" ContentType="image/svg+xml"/></Types>')
sources = [(ROOT / "README.md", "extension/README.md"), (ROOT / "requirements.txt", "extension/requirements.txt")]
sources.append((ROOT / "SCOPED_TIME.md", "extension/SCOPED_TIME.md"))
sources.append((ROOT / "REVISION_CHAINING_EXPERIMENT.md", "extension/REVISION_CHAINING_EXPERIMENT.md"))
types = types.replace(b'</Types>', b'<Default Extension="onnx" ContentType="application/octet-stream"/></Types>')
for ext in ("pdf","tex","jsonl","srs","compiled","key","wasm","bin","mjs","nr","dat"):
    types = types.replace(b"</Types>", f'<Default Extension="{ext}" ContentType="application/octet-stream"/></Types>'.encode())
for directory, patterns in [("extension", ["*.js", "package.json", "paper-presence.svg"]), ("backend", ["*.py"]),
                            ("backend/receiptbatch", ["main.nr","vk.key"]), ("backend/receiptdata", ["main.nr","vk.key","profile.json"]), ("backend/scopeddata", ["main.nr","vk.key"]), ("backend/swelldata", ["main.nr","evidence.bin","vk.key"]), ("backend/hmmdata", ["model.onnx","settings.json","policy.json","model.compiled","*.key"]), ("backend/zkdata", ["settings.json","public.srs","vk.key"]), ("backend/models", ["*.onnx", "*.txt"]), ("web", ["*.html", "*.css", "*.js"])]:
    for pattern in patterns:
        for path in sorted((ROOT / directory).glob(pattern)):
            dest = "extension/" + ("" if directory == "extension" else directory + "/") + path.name
            sources.append((path, dest))
for name in ("*.py", "*.nr", "temperature-zero-v2.json", "github-trusted-root.jsonl", "README.md", "transport/Cargo.toml", "transport/Cargo.lock", "transport/src/*.rs"):
    for path in sorted((ROOT / "continuity").glob(name)):
        sources.append((path, "extension/" + path.relative_to(ROOT).as_posix()))
for name in ("edition_audit.py", "delay_puzzle.py", "sample_plan.py", "work_audit.py", "requirements.txt",
             "README.md", "work_audit_key/main.nr", "work_audit_key/vk.key"):
    path = ROOT / "experiments/sampled_time" / name
    sources.append((path, "extension/" + path.relative_to(ROOT).as_posix()))
for name in ("experiment.py", "window_proof.py", "models.json", "window.nr", "session.nr", "window_key.key", "window_key.json"):
    path = ROOT / "experiments/presence_proof" / name
    sources.append((path, "extension/" + path.relative_to(ROOT).as_posix()))
for name in ("private_time/README.md","private_time/merkle-image-id.txt","private_time/merkle-allocation.bin","verifier-site/circuits/merkle-time.wasm","reports/paper-presence-0.7.27-private-recording-minutes.pdf",
             "reports/paper-presence-0.7.27-private-recording-minutes.tex", "reports/paper-presence-0.7.26-semaphore-nullifiers.pdf","camera_maps/RISC-Zero-LICENSE.txt", "camera_maps/window.bin", "camera_maps/verify.mjs", "verifier-site/map-receipt.mjs",
             "verifier-site/circuits/camera-map.wasm", "private_time/bin/private-time-prover", "private_time/image-id.txt", "private_time/allocation.bin", "private_time/verify.mjs",
             "verifier-site/circuits/private-time.wasm"):
    sources.append((ROOT / name, "extension/" + name))
# Include the tested Apple Silicon executable. Other hosts can select their native
# r0vm in the same tools directory used by the rest of the extension.
prover = ROOT / ".continuity-tools/bin/r0vm"
if hashlib.sha256(prover.read_bytes()).hexdigest() != "52651dc0fd0afbe6cf91bf6bf67f7da63c56a1d5f3fdcdda617f9c75e3eae5fd":
    raise ValueError("Expected the pinned Apple Silicon RISC Zero 3.1.0 release binary")
sources.append((prover, "extension/camera_maps/bin/r0vm"))
for name in ("nargo","bb"):
    sources.append((ROOT/".continuity-tools/bin"/name, "extension/backend/swelldata/bin/"+name))
for name in ("Noir-MIT.txt","Barretenberg.txt"):
    sources.append((ROOT/"verifier-site/continuity/licenses"/name,"extension/backend/swelldata/"+name))
proto = ROOT.parent / "prototype"
for name in ("revisionproof/__init__.py", "revisionproof/rfc3161.py", "revisionproof/protocol.py", "revisionproof/model.py", "timestamp_trust/freetsa-policy.json", "timestamp_trust/freetsa-root.pem",
             "timestamp_trust/opentsa-policy.json", "timestamp_trust/opentsa-root.pem", "timestamp_trust/opentsa-intermediates.pem"):
    sources.append((proto / name, "extension/camera_timestamp/" + name))
types = types.replace(b"</Types>", b'<Default Extension="pem" ContentType="text/plain"/></Types>')
with ZipFile(target, "w", ZIP_DEFLATED) as archive:
    archive.writestr("extension.vsixmanifest", ET.tostring(manifest, encoding="utf-8", xml_declaration=True))
    archive.writestr("[Content_Types].xml", types)
    # The largest fixed timestamp circuit uses a 2^19 domain. Include its public CRS
    # prefix so desktop proving also works without a network connection.
    for name, stride in (("bn254_g1.dat",64),("bn254_g1_compressed.dat",32)):
        with (ROOT/".continuity-tools/crs"/name).open("rb") as points:
            prefix = points.read((2**19+1)*stride)
            assert len(prefix)==(2**19+1)*stride
            archive.writestr("extension/backend/swelldata/crs/"+name,prefix)
    for source, dest in sources:
        archive.write(source, dest)
with ZipFile(target) as archive:
    assert archive.testzip() is None
    assert len(archive.namelist()) == len(set(archive.namelist()))
    ET.fromstring(archive.read("extension.vsixmanifest"))
    assert json.loads(archive.read("extension/package.json"))["main"] == "./extension.js"
sha = hashlib.sha256(target.read_bytes()).hexdigest()
(out / "SHA256SUMS.txt").write_text(f"{sha}  {target.name}\n")
print(f"Built {target.name}: {target.stat().st_size} bytes; SHA-256 {sha}")
