"""Generate and measure Open TSA sampled-second Noir proofs on synthetic fixtures only."""

import argparse
import csv
import hashlib
import io
import json
import os
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = ROOT / ".continuity-tools"
PROFILE = (
    (ROOT / "private_time/guest/src/profiles.rs")
    .read_text()
    .split("pub const OPEN:")[1]
)


def profile_bytes(name):
    return bytes(
        map(int, re.search(rf"\b{name}: &\[([0-9, ]+)\]", PROFILE)[1].split(","))
    )


LIST_POLICY = "utc-second-sha256-rfc3161-honk-v2"
TREE_POLICY = "utc-second-sha256-merkle-audit-v1"


def H(data):
    return hashlib.sha256(data).digest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def word(n):
    return n.to_bytes(4, "big")


def path_root(node, index, siblings):
    if len(siblings) != 10 or not 0 <= index < 1000:
        raise ValueError("Invalid sample position")
    for i, sibling in enumerate(siblings):
        node = H(b"\1" + (sibling + node if index >> i & 1 else node + sibling))
    return node


def decode(path, dense):
    s = io.BytesIO(path.read_bytes())

    def take(n):
        data = s.read(n)
        if len(data) != n:
            raise ValueError("Truncated fixture")
        return data

    def integer():
        return int.from_bytes(take(4), "big")

    def blob():
        return take(integer())

    assert integer() == len(s.getvalue()) - 4
    if dense:
        assert take(1) == b"\1"
    key, issuer, work = take(32), take(32), blob()
    if not dense:
        take(64)
        assert integer() == 1 and take(2) == b"\1\0"
    minute, recording = integer(), take(32)
    if dense:
        offset, count, slot = take(3)
        tags = [take(32) if i != slot else None for i in range(count)]
    else:
        (offset,) = blob()
        count = 1
        slot = 0
        tags = [None]
    nonce, info, attrs, sig = blob(), blob(), blob(), blob()
    index = integer()
    if dense:
        siblings = [take(32) for _ in range(10)]
    else:
        assert index == 0
        index = 413
    assert not s.read()
    cred = H(b"\1" + key)
    marker = H(b"\2" + key + (minute * 60 + offset).to_bytes(8, "big"))
    tags[slot] = marker
    entry = dict(
        credential=cred.hex(),
        issuer=issuer.hex(),
        work=work.decode(),
        minute=minute,
        policy="utc-second-sha256-rfc3161-honk-v2",
        recording_commitment=recording.hex(),
        markers_sha256=H(canonical([t.hex() for t in tags])).hex(),
    )
    ck = H(canonical(entry))
    leaf = H(b"\0" + marker + ck)
    if not dense:
        leaves = [H(b"demonstration-background-leaf" + word(i)) for i in range(1024)]
        leaves[index] = leaf
        siblings = []
        p = index
        while len(leaves) > 1:
            siblings.append(leaves[p ^ 1])
            leaves = [H(b"\1" + a + b) for a, b in zip(leaves[::2], leaves[1::2])]
            p //= 2
    root = path_root(leaf, index, siblings)
    signed = H(attrs)
    assert (
        len(info) == 205
        and info[37:69] == ck
        and info[101:118] == nonce
        and attrs[78:110] == H(info)
    )
    key_pub = rsa.RSAPublicNumbers(
        65537, int.from_bytes(profile_bytes("key"), "big")
    ).public_key()

    def signcheck(signature):
        key_pub.verify(
            signature, signed, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())
        )

    signcheck(sig)
    try:
        signcheck(bytes([sig[0] ^ 1]) + sig[1:])
    except InvalidSignature:
        pass
    else:
        raise AssertionError("Altered timestamp signature accepted")
    public = dict(
        credential=cred, issuer=issuer, work=work, marker=marker, signed_digest=signed
    )
    private = dict(
        key=key,
        minute=minute,
        offset=offset,
        recording=recording,
        count=count,
        slot=slot,
        tags=tags,
        serial=info[71:74],
        date=info[76:90],
        nonce=nonce,
        signing_time=attrs[48:60],
    )
    journal = H(
        b"pp-one-sample-benchmark-v1\0"
        + issuer
        + H(work)
        + cred
        + marker
        + signed
        + root
        + word(index)
    )
    return public, private, (root, index, siblings, leaf), journal


def read_tree_fixture(path):
    from asn1crypto import tsp

    f = json.loads(path.read_text())
    entry = f["entry"]
    key = bytes.fromhex(f["synthetic_key"])
    assert entry["policy"] == TREE_POLICY
    ck = H(canonical(entry))
    work = entry["work"].encode()
    issuer = bytes.fromhex(entry["issuer"])
    cred = H(b"\1" + key)
    assert cred.hex() == entry["credential"]
    rec = bytes.fromhex(entry["recording_commitment"])
    minute = entry["minute"]
    tags = [
        H(b"\2" + key + (minute * 60 + i).to_bytes(8, "big")) for i in range(f["count"])
    ]
    levels = [
        [
            H(b"\3" + tags[i]) if i < len(tags) else H(b"\4" + rec + bytes([i]))
            for i in range(64)
        ]
    ]
    for j in range(6):
        nodes = levels[-1]
        levels.append([H(b"\5" + a + b) for a, b in zip(nodes[::2], nodes[1::2])])
    assert levels[-1][0].hex() == entry["markers_sha256"]
    q = tsp.TimeStampReq.load(bytes.fromhex(f["query"]))
    cms = tsp.TimeStampResp.load(bytes.fromhex(f["response"]))["time_stamp_token"][
        "content"
    ]
    info = cms["encap_content_info"]["content"].parsed.dump()
    signer = cms["signer_infos"][0]
    attrs = signer["signed_attrs"].untag().dump()
    signed = H(attrs)
    pk = rsa.RSAPublicNumbers(
        65537, int.from_bytes(profile_bytes("key"), "big")
    ).public_key()
    pk.verify(
        signer["signature"].native,
        signed,
        padding.PKCS1v15(),
        utils.Prehashed(hashes.SHA256()),
    )
    assert (
        len(info) == 205
        and info[37:69] == ck
        and len(attrs) == 167
        and attrs[78:110] == H(info)
    )
    nonce = q["nonce"].contents
    assert info[101:118] == nonce and len(nonce) == 17
    slot = len(tags) // 2
    t = tags[slot]
    index = 413
    leaf = H(b"\0" + t + ck)
    siblings = [H(b"synthetic-outer-sibling" + word(j)) for j in range(10)]
    root = path_root(leaf, index, siblings)
    public = dict(
        credential=cred, issuer=issuer, work=work, marker=t, signed_digest=signed
    )
    private = dict(
        key=key,
        minute=minute,
        offset=slot,
        recording=rec,
        count=len(tags),
        slot=slot,
        tags=tags,
        serial=info[71:74],
        date=info[76:90],
        nonce=nonce,
        signing_time=attrs[48:60],
        tree_ck=ck,
        levels=levels,
    )
    return public, private, (root, index, siblings, leaf), None


def source(work_len, cap, outside, audits, tree_checkpoint):
    # Fixed wire template: canonical DER lengths, integer tags, generalized time with Z.
    body = (
        profile_bytes("prefix")
        + bytes(32)
        + b"\2\3"
        + bytes(3)
        + b"\x18\x0f"
        + bytes(14)
        + b"Z"
        + profile_bytes("middle")
        + b"\x02\x11"
        + bytes(17)
        + profile_bytes("suffix")
    )
    info = b"\x30\x81" + bytes([len(body)]) + body
    entry = canonical(
        dict(
            credential="C" * 64,
            issuer="I" * 64,
            work="W" * work_len,
            minute=12345678,
            policy=(TREE_POLICY if tree_checkpoint else LIST_POLICY),
            recording_commitment="R" * 64,
            markers_sha256="M" * 64,
        )
    )
    attr = profile_bytes("attrs")

    def arr(name, b):
        return f"global {name}: [u8;{len(b)}] = {list(b)};"

    first, last = map(int, re.search(r"first: (\d+), last: (\d+)", PROFILE).groups())
    constants = "\n".join(
        [
            arr("ENTRY_TEMPLATE", entry),
            arr("INFO_TEMPLATE", info),
            arr("ATTR_TEMPLATE", attr),
            f"global AUDITS:u32={audits};",
            f"global CAP:u32={cap};",
            f"global WORK_LEN:u32={work_len};",
            f"global FIRST:u64={first};",
            f"global LAST:u64={last};",
            f'global FIELD_START:[u32;4]={[entry.index(bytes([c])*64) for c in b"CIMR"]};',
            f'global MINUTE_START:u32={entry.index(b"12345678")};',
            f'global WORK_START:u32={entry.index(b"W"*work_len)};',
        ]
    )
    assert info[69:71] == b"\2\3" and len(info) == 205 and len(attr) == 167
    tree = """let audit=k;let index=indices[k];assert(index<1000);let mut node=leaf;
    for j in 0..10 {
        let mut msg=[0;65];msg[0]=1;let right=((index>>j)&1)==1;
        for k in 0..32 {msg[1+k]=if right {paths[audit][j][k]} else {node[k]};
                        msg[33+k]=if right {node[k]} else {paths[audit][j][k]};}
        node=digest(msg);
    }
    assert(node==root);"""
    template = (HERE / "sample.nr.in").read_text()
    if tree_checkpoint:
        template = (
            template.replace("@CHECKPOINT_INPUTS@", "inner_paths:[[[u8;32];6];AUDITS]")
            .replace("@OCCUPANCY_CHECK@", "")
            .replace("@MEMBER_CHECK@", "")
        )
        template = template.replace(
            "@CHECKPOINT_ROOT@", (HERE / "checkpoint_path.nr").read_text()
        )
    else:
        template = template.replace(
            "@CHECKPOINT_INPUTS@", "count:u8, slots:[u8;AUDITS], tags:[[u8;32];CAP]"
        )
        occupancy = "assert(count>0);assert(count as u32<=CAP);"
        if cap != 60:
            occupancy += "assert(count as u32==CAP);"
        template = template.replace("@OCCUPANCY_CHECK@", occupancy)
        template = template.replace(
            "@MEMBER_CHECK@",
            "let slot=slots[k];assert(slot<count);for j in 0..k {assert(slots[j]!=slot);}assert(tags[slot as u32]==markers[k]);",
        )
        template = template.replace(
            "@CHECKPOINT_ROOT@", (HERE / "marker_list.nr.in").read_text()
        )
    template = template.replace("@CONSTANTS@", constants).replace(
        "@LIST_HASH@",
        "digest_prefix(list,1+67*(count as u32))" if cap == 60 else "digest(list)",
    )
    template = template.replace(
        "@TREE_PUBLIC@",
        (
            "leaves: pub [[u8;32];AUDITS],"
            if outside
            else "root: pub [u8;32], indices: pub [u32;AUDITS], paths:[[[u8;32];10];AUDITS],"
        ),
    )
    template = template.replace(
        "@TREE_CHECK@", "assert(leaf==leaves[k]);" if outside else tree
    )
    sha = (ROOT / "backend/scopeddata/main.nr").read_text().split("// Absolute UTC")[0]
    return sha + (HERE / "prefix.nr").read_text() + template


def plain(v):
    return [plain(x) for x in v] if isinstance(v, (bytes, list)) else v


def measure(args, cwd, *, reject=False):
    log = cwd / "last-tool.log"
    start = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            with log.open("wb") as f:
                os.dup2(f.fileno(), 1)
                os.dup2(f.fileno(), 2)
            os.execv(str(args[0]), [str(a) for a in args])
        finally:
            os._exit(127)
    _, status, usage = os.wait4(pid, 0)
    if bool(status) != reject:
        raise RuntimeError(
            log.read_text()[-1600:] or f"unexpected exit {status}: {args[1]}"
        )
    return time.perf_counter() - start, usage.ru_maxrss * (
        1 if sys.platform == "darwin" else 1024
    )


def checkpoint_for(public, wit):
    return H(
        canonical(
            dict(
                credential=public["credential"].hex(),
                issuer=public["issuer"].hex(),
                markers_sha256=H(canonical([t.hex() for t in wit["tags"]])).hex(),
                minute=wit["minute"],
                policy="utc-second-sha256-rfc3161-honk-v2",
                recording_commitment=wit["recording"].hex(),
                work=public["work"].decode(),
            )
        )
    )


def run(folder, case, fixture, variant, reps, rows):
    public, wit, (root, index, siblings, leaf), journal = fixture
    tree_checkpoint = case == "tree"
    occupancy = wit["count"]
    cap = 60 if tree_checkpoint or variant.startswith("hidden") else occupancy
    outside = variant.endswith("outside")
    audits = 4 if variant.endswith("batch4") else 1
    outside = outside or audits == 4
    offsets = [wit["offset"]]
    slots = [wit["slot"]]
    markers = [public["marker"]]
    leaves = [leaf]
    indices = [index]
    paths = [siblings]
    if audits > 1:
        # Build a new synthetic frozen allocation with four known occupied positions.
        # Its timestamp is the original authentic receipt; selection/issuance are outside this benchmark.
        ck = wit.get("tree_ck") or checkpoint_for(public, wit)
        for off in range(60):
            e = wit["minute"] * 60 + off
            t = H(b"\2" + wit["key"] + e.to_bytes(8, "big"))
            if t not in markers and t in wit["tags"]:
                slots.append(wit["tags"].index(t))
                offsets.append(off)
                markers.append(t)
                leaves.append(H(b"\0" + t + ck))
                if len(markers) == audits:
                    break
        assert len(markers) == audits
        indices = [413, 86, 735, 996]
        nodes = [H(b"demonstration-background-leaf" + word(i)) for i in range(1024)]
        for i, x in zip(indices, leaves):
            nodes[i] = x
        paths = [[] for _ in indices]
        for level in range(10):
            for i, path in zip(indices, paths):
                path.append(nodes[(i >> level) ^ 1])
            nodes = [H(b"\1" + a + b) for a, b in zip(nodes[::2], nodes[1::2])]
        root = nodes[0]
    for i, x, path in zip(indices, leaves, paths):
        assert path_root(x, i, path) == root
        assert path_root(bytes([x[0] ^ 1]) + x[1:], i, path) != root
    public = dict(
        credential=public["credential"],
        issuer=public["issuer"],
        work=public["work"],
        markers=markers,
        signed_digest=public["signed_digest"],
    )
    public.update(dict(leaves=leaves) if outside else dict(root=root, indices=indices))
    wit = {k: v for k, v in wit.items() if k not in ("slot", "offset")}
    wit.update(
        offsets=offsets,
        slots=slots,
        tags=wit["tags"] + [bytes(32)] * (cap - wit["count"]),
    )
    if tree_checkpoint:
        levels = wit.pop("levels")
        wit.pop("tree_ck")
        wit["inner_paths"] = [
            [levels[j][(off >> j) ^ 1] for j in range(6)] for off in offsets
        ]
        for unused in ("count", "slots", "tags"):
            wit.pop(unused)
    if not outside:
        wit["paths"] = paths
    folder.mkdir(parents=True)
    (folder / "src").mkdir()
    (folder / "Nargo.toml").write_text(
        '[package]\nname="sample"\ntype="bin"\nauthors=[]\n'
    )
    (folder / "src/main.nr").write_text(
        source(len(public["work"]), cap, outside, audits, tree_checkpoint)
    )

    def inputs(v):
        (folder / "Prover.toml").write_text(
            "\n".join(f"{k} = {json.dumps(plain(val))}" for k, val in v.items())
        )

    inputs(public | wit)
    ng = TOOLS / "bin/nargo"
    bb = TOOLS / "bin/bb"
    bc = "target/sample.json"
    opts = ["-t", "evm", "-c", TOOLS / "crs"]
    compile_s, _ = measure([ng, "compile"], folder)
    setup_s, _ = measure([bb, "write_vk", "-b", bc, "-o", ".", *opts], folder)
    key = "vk"
    if not (folder / key).exists():
        raise RuntimeError("Missing verification key")

    # Host reconstructs the full expected public vector from trusted benchmark inputs.
    def flatten(v):
        if isinstance(v, int):
            return [v]
        return [x for item in v for x in flatten(item)]

    expected = b"".join(
        i.to_bytes(32, "big") for v in public.values() for i in flatten(v)
    )
    for run_id in range(1, reps + 1):
        w, wr = measure([ng, "execute", "sample"], folder)
        p, pr = measure(
            [
                bb,
                "prove",
                "-b",
                bc,
                "-w",
                "target/sample.gz",
                "-k",
                key,
                "-o",
                ".",
                *opts,
            ],
            folder,
        )
        assert (folder / "public_inputs").read_bytes() == expected
        measure(
            [bb, "verify", "-k", key, "-p", "proof", "-i", "public_inputs", *opts],
            folder,
        )
        rows.append(
            dict(
                case=case,
                audits=audits,
                occupancy=occupancy,
                variant=variant,
                run=run_id,
                witness_s=round(w, 4),
                proving_s=round(p, 4),
                generation_s=round(w + p, 4),
                peak_rss_bytes=max(wr, pr),
                compile_s=round(compile_s, 4),
                vk_setup_s=round(setup_s, 4),
                proof_bytes=(folder / "proof").stat().st_size,
            )
        )
    # Rebuild witnesses with invalid relations, independently of proof acceptance above.
    changes = [
        dict(offsets=[(offsets[0] + 1) % 60] + offsets[1:]),
        dict(date=b"20260101000000"),
        dict(signed_digest=bytes(32)),
        dict(issuer=bytes(32)),
        dict(recording=bytes(32)),
        dict(leaves=[bytes(32)] + leaves[1:]) if outside else dict(root=bytes(32)),
    ]
    if tree_checkpoint:
        paths_copy = [list(path) for path in wit["inner_paths"]]
        paths_copy[0][0] = bytes(32)
        changes.append(dict(inner_paths=paths_copy))
    if audits > 1:
        changes.append(dict(offsets=[offsets[1]] + offsets[1:]))
    for bad in changes:
        inputs(public | wit | bad)
        measure([ng, "execute", "sample"], folder, reject=True)
    inputs(public | wit)
    print(
        case,
        variant,
        "median generation",
        round(statistics.median(r["generation_s"] for r in rows[-reps:]), 3),
        "s",
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree-only", action="store_true")
    parser.add_argument(
        "--dense",
        type=Path,
        default=HERE / "fixtures/synthetic-36.in",
        help="Optional synthetic multi-marker RISC Zero audit witness with signature",
    )
    parser.add_argument(
        "--variants",
        nargs="+",
        choices=[
            "fixed-inside",
            "hidden-inside",
            "hidden-outside",
            "fixed-outside",
            "hidden-batch4",
        ],
        default=["fixed-inside", "hidden-inside", "hidden-outside", "hidden-batch4"],
    )
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--csv", type=Path, required=True)
    args = parser.parse_args()
    assert args.runs >= 1
    fixtures = [
        ("sparse", decode(ROOT / "tests/fixtures/private-time/valid.input", False))
    ]
    if args.dense:
        fixtures.append(("dense", decode(args.dense, True)))
    if args.tree_only:
        fixtures = [("tree", read_tree_fixture(HERE / "fixtures/synthetic-tree.json"))]
    rows = []
    for case, fixture in fixtures:
        if fixture[-1] is not None:
            expected = {
                "sparse": "6a95c2adaa2ac7429224727c7a3a934bf05514cada4676ca6acd074c65acb6fe",
                "dense": "c8f70113afdece603f08f5e91fe934881a96ba2cffb7d096bfcfb5c1257ea4a0",
            }
            if case == "sparse" or args.dense == HERE / "fixtures/synthetic-36.in":
                assert fixture[-1].hex() == expected[case]
            print(case, "RISC Zero comparison journal", fixture[-1].hex(), flush=True)
        for variant in args.variants:
            if case == "tree" and not variant.startswith("hidden"):
                continue
            if variant.endswith("batch4") and fixture[1]["count"] < 4:
                continue
            with tempfile.TemporaryDirectory(prefix="pp-noir-audit-") as tmp:
                run(Path(tmp) / "sample", case, fixture, variant, args.runs, rows)
            with args.csv.open("w") as out:
                writer = csv.DictWriter(out, fieldnames=rows[0])
                writer.writeheader()
                writer.writerows(rows)
