"""Reader-controlled continuity witness keys. No certificate or project supplies this list."""
import json
from pathlib import Path
import re


def key_hex(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise ValueError("Expected a 64-digit Ed25519 notary public key")
    return value.lower()


def trusted_notaries(path=None):
    default = Path.home() / ".paper-presence" / "trusted-notaries.json"
    policy = path if path is not None else default
    try:
        entries = json.loads(policy.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if path is not None:
            raise
        return {}
    if not isinstance(entries, dict) or any(not name.strip() for name in entries):
        raise ValueError(f"Expected a JSON object mapping independent notary names to public keys in {policy}")
    return {name: key_hex(key) for name, key in entries.items()}


def local_public_key(state):
    try:
        return key_hex((Path(state) / "continuity-notary-public-key.txt").read_text().strip())
    except FileNotFoundError:
        return None


def witness_key(claimed_key, personal, pins, personal_key):
    claimed = key_hex(claimed_key)
    if type(personal) is not bool:
        raise ValueError("Missing or invalid continuity witness type")
    if personal:
        if claimed != personal_key:
            raise ValueError("Personal-test continuity requires its separately trusted personal notary key")
        return personal_key
    if claimed == personal_key or claimed not in pins.values():
        raise ValueError("Untrusted independent continuity notary. Configure its independently obtained public key in the trusted notary list.")
    return claimed


if __name__ == "__main__":
    print(json.dumps(trusted_notaries()))
