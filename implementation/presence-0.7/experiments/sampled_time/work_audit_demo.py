"""Produce a work-bound audit with the archived, genuinely timestamped 36-second synthetic recording."""

import argparse
import base64
import json
from pathlib import Path
import tempfile
import time

from asn1crypto import tsp
import benchmark as bench
from work_audit import HERE, KEY_DIR, VK, build_audit, verify_audit


def demo(destination):
    fixture = HERE / "fixtures/synthetic-tree.json"
    public, witness, _, _ = bench.read_tree_fixture(fixture)
    token = tsp.TimeStampResp.load(bytes.fromhex(json.loads(fixture.read_text())["response"]))
    sig = token["time_stamp_token"]["content"]["signer_infos"][0]["signature"].native
    tags = sorted(witness["tags"])
    offsets = {tag: i for i, tag in enumerate(witness["tags"])}
    leaves = [bench.H(b"\0" + tag + witness["tree_ck"]) for tag in tags]
    width = 1 << (len(leaves) - 1).bit_length()
    nodes = leaves + [bench.H(b"pp/work-audit/padding/v1") for _ in range(width - len(tags))]
    tree = [nodes]
    while len(nodes) > 1:
        nodes = [bench.H(b"\1" + a + b) for a, b in zip(nodes[::2], nodes[1::2])]
        tree.append(nodes)
    claim = dict(
        issuer=public["issuer"].hex(),
        credential=public["credential"].hex(),
        work_id=public["work"].decode(),
        allocation_id="synthetic-work-audit",
        pdf_sha256=bench.H(b"synthetic edition").hex(),
        markers=[x.hex() for x in tags],
        root=nodes[0].hex(),
    )
    if bench.H((KEY_DIR / "vk.key").read_bytes()).hex() != VK:
        raise ValueError("Incorrect installed verification key")
    with tempfile.TemporaryDirectory() as t:
        folder = Path(t)
        (folder / "src").mkdir()
        (folder / "Nargo.toml").write_text('[package]\nname="sample"\ntype="bin"\nauthors=[]\n')
        (folder / "src/main.nr").write_text(bench.source(36, 60, True, 1, True))
        nargo, bb = [bench.TOOLS / "bin" / name for name in ("nargo", "bb")]
        bench.measure([nargo, "compile"], folder)

        def prove(position):
            off = offsets[tags[position]]
            inputs = {k: public[k] for k in ("credential", "issuer", "work", "signed_digest")}
            inputs.update(
                markers=[tags[position]],
                leaves=[leaves[position]],
                offsets=[off],
                inner_paths=[[witness["levels"][j][(off >> j) ^ 1] for j in range(6)]],
            )
            for name in ("key", "minute", "recording", "serial", "date", "nonce", "signing_time"):
                inputs[name] = witness[name]
            (folder / "Prover.toml").write_text(
                "\n".join(f"{k} = {json.dumps(bench.plain(v))}" for k, v in inputs.items())
            )
            bench.measure([nargo, "execute", "sample"], folder)
            bench.measure(
                [
                    bb,
                    "prove",
                    "-t",
                    "evm",
                    "-c",
                    bench.TOOLS / "crs",
                    "-k",
                    KEY_DIR / "vk.key",
                    "-b",
                    "target/sample.json",
                    "-w",
                    "target/sample.gz",
                    "-o",
                    ".",
                ],
                folder,
            )
            return dict(
                position=position,
                leaf=leaves[position].hex(),
                path=[level[(position >> j) ^ 1].hex() for j, level in enumerate(tree[:-1])],
                signed_digest=public["signed_digest"].hex(),
                signature=base64.b64encode(sig).decode(),
                proof=base64.b64encode((folder / "proof").read_bytes()).decode(),
            )

        start = time.perf_counter()
        audit = build_audit(claim, prove)
        produced = time.perf_counter()
        positions = verify_audit(claim, audit)
        checked = time.perf_counter()
    destination.mkdir(parents=True, exist_ok=True)
    for name, data in (("claim", claim), ("audit", audit)):
        (destination / (name + ".json")).write_bytes(bench.canonical(data))
    print(
        f"{len(positions)} openings, generation {produced-start:.2f}s, offline check {checked-produced:.2f}s"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    demo(parser.parse_args().destination)
