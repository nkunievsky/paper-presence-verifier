"""Benchmark and independently verify the experimental face, print-attack, and timing circuit."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
from zipfile import ZipFile
import secrets
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "continuity"))
from toolchain import TOOLS, executable

POLICY = "experimental-private-tiles-face-pad-v1"
STEPS = 16
MODELS = json.loads((HERE / "models.json").read_text())
CASES = (
    "one",
    "one",
    "one",
    "one",
    "two",
    "repeat",
    "wrong-project",
    "unfocused-window",
    "one",
    "two",
    "gap",
    "one",
    "one",
    "one",
    "empty",
    "spoof",
)
TIMES = (
    0,
    1000,
    2000,
    3000,
    4000,
    5000,
    6000,
    7000,
    8000,
    9000,
    15000,
    16000,
    17000,
    18000,
    19000,
    20000,
)


def circuit_source():
    weights = ""
    for name, model in MODELS.items():
        key = name.upper()
        coef = model["weights"]
        weights += f"global {key}_WEIGHTS: [i32; {len(coef)}] = {coef};\n"
        weights += f"global {key}_BIAS: i32 = {model['bias']};\n"
    shared = (ROOT / "continuity/constraints.nr").read_text().split("fn opening<")[0]
    return shared + weights + (HERE / "session.nr").read_text()


def context_bytes(paper, session):
    return hashlib.sha256(
        json.dumps([POLICY, paper, session], separators=(",", ":")).encode()
    ).digest()


def fixture(archive):
    from models import decision, face_features, nuaa_rows, texture_features

    # Construct a mechanical test with known decisions. Accuracy is measured on
    # the entire held-out set separately in train.py, without this selection.
    positive, print_attack = [], None
    with ZipFile(archive) as z:
        for _, person, live, pixels in nuaa_rows(z):
            if person != 1:
                continue
            data = pixels.tobytes()
            face = decision(face_features(pixels), MODELS["face"])
            pad = decision(texture_features(pixels), MODELS["pad"])
            if live and face and pad and data not in positive and len(positive) < 30:
                positive.append(data)
            if not live and face and not pad:
                print_attack = data
            if len(positive) == 30 and print_attack is not None:
                break
    if len(positive) < 30 or print_attack is None:
        raise ValueError("Expected NUAA normalized real and print-attack fixtures")
    empty = bytes(256)
    rows = []
    previous_pair = None
    for i, (case, t) in enumerate(zip(CASES, TIMES, strict=True)):
        if case == "repeat":
            pair = previous_pair
        else:
            left = positive[i]
            if case == "empty":
                left = empty
            elif case == "spoof":
                left = print_attack
            right = positive[i + 15] if case == "two" else empty
            pair = (left, right)
        previous_pair = pair
        focused, project = case != "unfocused-window", case != "wrong-project"
        rows.append(struct.pack(">IBBH", t, focused, project, 0) + b"".join(pair))
    return rows


def account(rows):
    """Independent integer reference; each row holds time/context and *all* frame pixels."""
    import numpy as np
    from models import decision, face_features, texture_features

    if len(rows) != STEPS:
        raise ValueError(f"Expected exactly {STEPS} observations")
    seen, credits = set(), []
    streak = until = last = 0
    for i, row in enumerate(rows):
        if len(row) != 520:
            raise ValueError(
                "Each observation must contain an eight-byte header and two full 16x16 tiles"
            )
        t, focus, project, age = struct.unpack(">IBBH", row[:8])
        if t > 86400000 or (t != 0 if i == 0 else t < last + 650):
            raise ValueError("Invalid observation time")
        if focus > 1 or project > 1:
            raise ValueError("Invalid focus or editor flag")
        tiles = (row[8:264], row[264:])
        good = False
        for tile in tiles:
            pixels = np.frombuffer(tile, dtype="uint8").reshape(16, 16)
            if (
                tile not in seen
                and decision(face_features(pixels), MODELS["face"])
                and decision(texture_features(pixels), MODELS["pad"])
            ):
                good = True
        seen.update(tiles)
        qualifies = focus and project and age < 2500 and good
        if t - last > 2500 or not qualifies:
            streak = 0
        if qualifies:
            streak += 1
        if streak == 3:
            until = (t + 999) // 1000
        credited = max(0, t // 1000 - until) if streak > 3 else 0
        if credited:
            until = t // 1000
        credits.append(credited)
        last = t
    return credits


def proof_session(record, claim, witness=None, *, rebuild_key=False, export_key=None):
    # All verification keys and public inputs are derived here by the verifier.
    if record["policy"] != POLICY or claim["policy"] != POLICY:
        raise ValueError("Unknown experimental policy")
    seconds = claim["seconds"]
    if type(seconds) != int or not 0 <= seconds <= 86400:
        raise ValueError("Invalid duration")
    context = context_bytes(record["paper"], record["session"])
    root = bytes.fromhex(record["commitment"])
    if len(root) != 32:
        raise ValueError("Invalid recording commitment")
    public = b"".join(int(v).to_bytes(32, "big") for v in (*context, *root, seconds))
    params = None
    if witness is not None:
        rows, salt = witness
        params = dict(
            context=list(context),
            recording=list(root),
            seconds=seconds,
            blind=list(salt),
            rows=[list(r) for r in rows],
        )
    return run_circuit(
        circuit_source(),
        POLICY,
        "verification",
        public,
        claim,
        params,
        rebuild_key=rebuild_key,
        export_key=export_key,
    )


def run_circuit(
    source,
    policy,
    key_name,
    public,
    claim,
    params=None,
    *,
    rebuild_key=False,
    export_key=None,
):
    nargo, bb = executable("nargo", "NARGO"), executable("bb", "BB")
    crs = ["-c", os.environ.get("BB_CRS_PATH", str(TOOLS / "crs")), "-t", "evm"]
    with tempfile.TemporaryDirectory(prefix="presence-coverage-") as folder:
        work = Path(folder)
        (work / "src").mkdir()
        (work / "Nargo.toml").write_text(
            '[package]\nname="session"\ntype="bin"\nauthors=[]\n'
        )
        (work / "src/main.nr").write_text(source)

        def run(*args):
            result = subprocess.run(args, cwd=work, capture_output=True)
            if result.returncode:
                msg = (
                    result.stderr.decode(errors="replace")[-2000:]
                    if args[1] == "compile"
                    else ""
                )
                raise ValueError(f"{Path(args[0]).name} {args[1]} failed. {msg}")

        circuit = "target/session.json"
        if params is not None or rebuild_key or export_key:
            run(nargo, "compile")
            run(bb, "write_vk", "-b", circuit, "-o", ".", *crs)
        else:
            # Load only the key from this trusted verifier distribution.
            manifest = json.loads((HERE / (key_name + ".json")).read_text())
            key = (HERE / (key_name + ".key")).read_bytes()
            if (
                manifest["policy"] != policy
                or hashlib.sha256(source.encode()).hexdigest()
                != manifest["circuit_sha256"]
                or hashlib.sha256(key).hexdigest() != manifest["key_sha256"]
            ):
                raise ValueError(
                    "The local circuit and bundled verification key do not match the policy manifest"
                )
            (work / "vk").write_bytes(key)
        if params is not None:
            (work / "Prover.toml").write_text(
                "\n".join(f"{k} = {json.dumps(v)}" for k, v in params.items())
            )
            run(nargo, "execute", "session")
            run(
                bb,
                "prove",
                "-b",
                circuit,
                "-k",
                "vk",
                "-w",
                "target/session.gz",
                "-o",
                ".",
                *crs,
            )
            if (work / "public_inputs").read_bytes() != public:
                raise ValueError("Unexpected public inputs")
        else:
            (work / "proof").write_bytes(
                base64.b64decode(claim["proof"], validate=True)
            )
            (work / "public_inputs").write_bytes(public)
        run(bb, "verify", "-k", "vk", "-p", "proof", "-i", "public_inputs", *crs)
        if export_key:
            with export_key.open("xb") as output:
                output.write((work / "vk").read_bytes())
        return (work / "proof").read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True, dest="command")
    demo = sub.add_parser("demo")
    demo.add_argument("archive", type=Path)
    demo.add_argument("out", type=Path)
    verify = sub.add_parser("verify")
    verify.add_argument("recording", type=Path)
    verify.add_argument("claim", type=Path)
    verify.add_argument(
        "--rebuild-key",
        action="store_true",
        help="Derive the verification key from the local circuit",
    )
    verify.add_argument(
        "--export-derived-key",
        type=Path,
        help="Write the independently derived key after verification",
    )
    encode = sub.add_parser(
        "encode",
        help="Convert private frames and editor reports into canonical observations",
    )
    encode.add_argument("manifest", type=Path)
    encode.add_argument("observations", type=Path)
    commit = sub.add_parser(
        "commit", help="Commit a private canonical observations file"
    )
    commit.add_argument("paper", help="Public opaque edition identifier")
    commit.add_argument("observations", type=Path)
    commit.add_argument("recording", type=Path)
    commit.add_argument("opening", type=Path, help="Private opening salt")
    prove = sub.add_parser(
        "prove", help="Prove the duration under an existing commitment"
    )
    for name in ("recording", "observations", "opening", "claim"):
        prove.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.command == "encode":
        from PIL import Image, ImageOps

        events = json.loads(args.manifest.read_text())
        if not isinstance(events, list) or len(events) != STEPS:
            raise ValueError("Expected a list of 16 observations")
        rows = []
        for event in events:
            focused, project = event["focused"], event["project_editor"]
            if type(focused) is not bool or type(project) is not bool:
                raise ValueError("Expected Boolean focus and project-editor reports")
            with Image.open(args.manifest.parent / event["frame"]) as im:
                frame = (
                    ImageOps.exif_transpose(im)
                    .convert("L")
                    .resize((32, 16), Image.Resampling.BOX)
                )
            header = struct.pack(
                ">IBBH", event["time_ms"], focused, project, event["heartbeat_age_ms"]
            )
            rows.append(
                header
                + frame.crop((0, 0, 16, 16)).tobytes()
                + frame.crop((16, 0, 32, 16)).tobytes()
            )
        account(rows)
        with open(
            os.open(args.observations, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
            "wb",
        ) as out:
            out.write(b"".join(rows))
        return
    if args.command == "verify":
        record, claim = [
            json.loads(p.read_text()) for p in (args.recording, args.claim)
        ]
        proof_session(
            record,
            claim,
            rebuild_key=args.rebuild_key,
            export_key=args.export_derived_key,
        )
        print(
            f"Verified {claim['seconds']} experimental seconds from the committed private frames using the experimental face and print-attack models."
        )
        return
    if args.command in ("commit", "prove"):
        data = args.observations.read_bytes()
        if len(data) != 520 * STEPS:
            raise ValueError("Expected 16 complete canonical observations")
        rows = [data[i : i + 520] for i in range(0, len(data), 520)]
        if args.command == "commit":
            salt = secrets.token_bytes(32)
            record = recording(args.paper, rows, salt)
            with open(
                os.open(args.opening, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as f:
                f.write(salt)
            with args.recording.open("x") as f:
                json.dump(record, f)
        else:
            record = json.loads(args.recording.read_text())
            salt = args.opening.read_bytes()
            if (
                len(salt) != 32
                or commitment(record, rows, salt) != record["commitment"]
            ):
                raise ValueError("Observations do not match the recording commitment")
            claim = {"policy": POLICY, "seconds": sum(account(rows))}
            proof = proof_session(record, claim, (rows, salt))
            claim["proof"] = base64.b64encode(proof).decode()
            with args.claim.open("x") as f:
                json.dump(claim, f)
        return
    args.out.mkdir(parents=True, exist_ok=False)
    rows = fixture(args.archive)
    credits = account(rows)
    if [t for t, c in zip(TIMES, credits) if c] != [3000, 4000, 18000] or sum(
        credits
    ) != 3:
        raise ValueError("Fixture decisions differ from the expected timeline")
    salt = secrets.token_bytes(32)
    record = recording("public-fixture", rows, salt)
    (args.out / "recording.json").write_text(json.dumps(record, indent=2) + "\n")
    claim = {"policy": POLICY, "seconds": sum(credits)}
    start = time.perf_counter()
    proof = proof_session(record, claim, (rows, salt))
    claim["proof"] = base64.b64encode(proof).decode()
    (args.out / "claim.json").write_text(json.dumps(claim, indent=2) + "\n")
    trace = [
        dict(case=c, time_ms=t, added_seconds=n)
        for c, t, n in zip(CASES, TIMES, credits, strict=True)
    ]
    import resource

    metrics = dict(
        seconds=sum(credits),
        trace=trace,
        proof_bytes=len(proof),
        compile_prove_verify_wall_s=round(time.perf_counter() - start, 2),
        max_child_rss_native_units=resource.getrusage(
            resource.RUSAGE_CHILDREN
        ).ru_maxrss,
    )
    print(json.dumps(metrics, indent=2))


def commitment(record, rows, salt):
    context = context_bytes(record["paper"], record["session"])
    return hashlib.sha256(context + salt + b"".join(rows)).hexdigest()


def recording(paper, rows, salt):
    record = {"policy": POLICY, "paper": paper, "session": secrets.token_hex(16)}
    record["commitment"] = commitment(record, rows, salt)
    return record


if __name__ == "__main__":
    main()
