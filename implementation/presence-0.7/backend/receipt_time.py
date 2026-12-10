"""Offline, exhaustive checkpoint proof. The opening is shared with the allocation guest."""

import base64
import hashlib
import json
import re
import threading
from pathlib import Path

from asn1crypto import tsp
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from build import canonical
from swell_proof import execute

DATA = Path(__file__).with_name("receiptdata")
VK = "9a2746d79468c17141eae81c1fdd4166a764de5fc4503bdb2a55f3d789568510"
PROFILE = json.loads((DATA / "profile.json").read_text())
PUBLIC_KEY = rsa.RSAPublicNumbers(65537, int(PROFILE["modulus"], 16)).public_key()
LOCK = threading.Lock()


def binding(entry, last):
    checkpoint = hashlib.sha256(canonical(entry)).digest()
    link = hashlib.sha256(
        b"PP/time/receipt/v2" + checkpoint + entry["minute"].to_bytes(4, "big") + bytes([last])
    ).hexdigest()
    return checkpoint, link


def prepare(entry, last, authority, query, response):
    """Use native private verification inside the allocation guest for other valid DER profiles."""
    if authority != "opentsa":
        return None
    q = tsp.TimeStampReq.load(query)
    signed = tsp.TimeStampResp.load(response)["time_stamp_token"]["content"]
    signer = signed["signer_infos"][0]
    info = signed["encap_content_info"]["content"].parsed.dump()
    attrs = signer["signed_attrs"].untag().dump()
    nonce = q["nonce"].contents
    checkpoint, link = binding(entry, last)
    if len(info) != 205 or len(attrs) != 167 or len(nonce) != 17:
        return None
    expected_info = bytearray.fromhex(PROFILE["info"])
    expected_info[37:69] = checkpoint
    expected_info[71:74] = info[71:74]
    expected_info[76:90] = info[76:90]
    expected_info[101:118] = nonce
    expected_attrs = bytearray.fromhex(PROFILE["attrs"])
    expected_attrs[48:60] = attrs[48:60]
    expected_attrs[78:110] = hashlib.sha256(info).digest()
    if info != expected_info or attrs != expected_attrs or not attrs[48:60].isdigit():
        return None
    item = dict(
        link=link,
        signed_digest=hashlib.sha256(attrs).hexdigest(),
        signature=base64.b64encode(signer["signature"].native).decode(),
    )
    witness = dict(
        checkpoint=list(checkpoint),
        minute=entry["minute"],
        last=last,
        serial=list(info[71:74]),
        date=list(info[76:90]),
        nonce=list(nonce),
        signing_time=list(attrs[48:60]),
    )
    check_signature(item)
    return item, witness


def inputs(item):
    return {k: list(bytes.fromhex(item[k])) for k in ("link", "signed_digest")}


def check_signature(item):
    if (
        any(
            not isinstance(item.get(k), str) or not re.fullmatch("[0-9a-f]{64}", item[k])
            for k in ("link", "signed_digest")
        )
        or not isinstance(item.get("signature"), str)
        or len(item["signature"]) != 684
    ):
        raise ValueError("Invalid timestamp signature inputs")
    try:
        sig = base64.b64decode(item["signature"], validate=True)
        if len(sig) != 512:
            raise ValueError("Invalid timestamp signature length")
        PUBLIC_KEY.verify(
            sig,
            bytes.fromhex(item["signed_digest"]),
            padding.PKCS1v15(),
            utils.Prehashed(hashes.SHA256()),
        )
    except (InvalidSignature, TypeError, KeyError) as e:
        raise ValueError("Invalid independent timestamp signature") from e


def generate(prepared):
    metadata, witness = prepared
    item = dict(metadata)
    with LOCK:
        execute(inputs(item), item, witness, circuit_data=DATA, vk_hash=VK)
    return item


def verify(item):
    if not isinstance(item, dict) or set(item) != {"link", "signed_digest", "signature", "proof"}:
        raise ValueError("Invalid private receipt evidence")
    check_signature(item)
    execute(inputs(item), item, circuit_data=DATA, vk_hash=VK)


BATCH = 8
BATCH_DATA = DATA.with_name("receiptbatch")
BATCH_VK = "3d6ca16ddd274d3b5b6f86a4f1d474c2540c5397cb55bfdd2f3495027be65d27"


def members(group):
    if not isinstance(group, dict):
        raise ValueError("Invalid receipt group")
    if "members" not in group:
        return [group]
    items = group["members"]
    if set(group) != {"members", "proof"} or not isinstance(items, list) or not 1 <= len(items) <= BATCH:
        raise ValueError("Invalid receipt batch")
    if any(
        not isinstance(item, dict) or set(item) != {"link", "signed_digest", "signature"}
        for item in items
    ):
        raise ValueError("Invalid receipt batch member")
    return items


def padded(items):
    return [*items, *([items[-1]] * (BATCH - len(items)))]


def batch_inputs(items):
    return {
        name: list(b"".join(bytes.fromhex(item[field]) for item in padded(items)))
        for name, field in (("links", "link"), ("digests", "signed_digest"))
    }


def generate_batch(prepared):
    prepared = sorted(prepared, key=lambda pair: pair[0]["link"])
    if not 1 <= len(prepared) <= BATCH:
        raise ValueError("Invalid receipt batch size")
    items, witnesses = zip(*prepared)
    item = {"members": list(items)}
    prior = padded(witnesses)
    witness = {field: [w[field] for w in prior] for field in witnesses[0]}
    with LOCK:
        execute(batch_inputs(items), item, witness, circuit_data=BATCH_DATA, vk_hash=BATCH_VK)
    return item


def verify_group(group):
    items = members(group)
    if "members" not in group:
        verify(group)
        return
    for item in items:
        check_signature(item)
    execute(batch_inputs(items), group, circuit_data=BATCH_DATA, vk_hash=BATCH_VK)


def ordered_links(groups, count):
    if not isinstance(groups, list) or len(groups) > count:
        raise ValueError("Invalid private receipt count")
    links = []
    previous = ""
    for group in groups:
        chunk = [item.get("link") for item in members(group)]
        if (
            any(not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v) for v in chunk)
            or chunk != sorted(chunk)
            or chunk[0] <= previous
        ):
            raise ValueError("Invalid or unordered private receipt binding")
        links.extend(chunk)
        previous = chunk[0]
    if len(links) > count or len(set(links)) != len(links):
        raise ValueError("Repeated or excess private receipt bindings")
    return sorted(links)
