"""Private proof generation and independently pinned reader verification.

Timestamp signatures in this module are LOCAL TEST FIXTURES. They are not
independent historical witnesses. Do not publish private input/witness files.
"""
from __future__ import annotations
import asyncio
import hashlib
import inspect
import json
import time
import tempfile
import re
from datetime import datetime, timezone
from pathlib import Path

import ezkl
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .model import canonical_json, sha256_file, INPUT_SIZE

SCOPE = 'two complete ASCII snippets, each 1..192 bytes; no truncation'


class Rejected(ValueError):
    pass


def parse_proof(raw):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Rejected('Duplicate JSON key in proof')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeDecodeError) as e:
        raise Rejected('Malformed proof JSON') from e


def policy_id(approved):
    return hashlib.sha256(canonical_json(approved)).hexdigest()


def commitment(encoded):
    if len(encoded) != INPUT_SIZE or any(type(v) is not int for v in encoded):
        raise ValueError('Commit exactly one integer-encoded draft tensor')
    # One field element per byte/length. buffer_to_felts uses a different packing.
    return ezkl.poseidon_hash([ezkl.float_to_felt(float(v), 0) for v in encoded])[0]


def make_expected(approved, a, b, context):
    """Freeze independently of the generated proof; real clients use capture receipts."""
    return {'policy_id': policy_id(approved), 'scope': SCOPE, 'context': context,
            'commitments': [commitment(a), commitment(b)]}


def fixture_receipts(expected):
    """Return public receipts + trusted keys. Never claims independent timestamping."""
    keys, receipts = {}, []
    for i, c in enumerate(expected['commitments']):
        key = Ed25519PrivateKey.generate()
        name = f'local-fixture-{i}'
        keys[name] = key.public_key().public_bytes_raw().hex()
        payload = {'kind': 'local-test-fixture', 'witness': name,
                   'commitment': c, 'role': ['A', 'B'][i],
                   'policy_id': expected['policy_id'], 'context': expected['context'],
                   'scope': SCOPE, 'issued_at': datetime.now(timezone.utc).isoformat()}
        receipts.append({'payload': payload, 'signature': key.sign(canonical_json(payload)).hex()})
    return receipts, keys


def check_receipts(receipts, expected, trusted_keys):
    if len(receipts) != 2:
        raise Rejected('Expected two ordered capture fixtures')
    for i, receipt in enumerate(receipts):
        p = receipt['payload']
        checks = {'kind':'local-test-fixture', 'commitment':expected['commitments'][i],
                  'role':['A','B'][i], 'policy_id':expected['policy_id'],
                  'scope':SCOPE, 'context':expected['context']}
        if any(p.get(k) != v for k,v in checks.items()):
            raise Rejected('Receipt does not bind the expected statement')
        if p.get('witness') not in trusted_keys:
            raise Rejected('Unaccepted fixture signing key')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_keys[p['witness']])).verify(
                bytes.fromhex(receipt['signature']), canonical_json(p))
            datetime.fromisoformat(p['issued_at'])
        except (InvalidSignature, ValueError, KeyError) as e:
            raise Rejected('Invalid fixture signature or timestamp syntax') from e


def check_backend(backend, approved):
    if ezkl.__version__ != approved['ezkl_version']:
        raise Rejected('Unaccepted EZKL version')
    # Paths are fixed by reader code, not by arbitrary filenames in an attachment.
    names = {'onnx':'model.onnx','settings':'settings.json','vk':'vk.key','srs':'kzg17.srs'}
    for name, filename in names.items():
        if sha256_file(backend / filename) != approved['hashes'][name]:
            raise Rejected(f'Unaccepted {name} artifact')


def verify_classification(bundle, backend, approved, expected):
    """approved/expected MUST arrive independently of the author's bundle.

    Returns a verified classification (including zero), or raises Rejected.
    The embedded proof is checked with the reader's fixed VK/settings/SRS.
    """
    backend = Path(backend)
    if expected.get('policy_id') != policy_id(approved) or expected.get('scope') != SCOPE:
        raise Rejected('Reader expectation does not match accepted policy/scope')
    for k in ('policy_id','scope','context','commitments'):
        if bundle.get(k) != expected.get(k):
            raise Rejected(f'Statement substitution: {k}')
    check_backend(backend, approved)
    proof_path = Path(bundle['proof_path'])  # caller chooses local path; no network fetch
    # Parse and cryptographically verify ONE byte snapshot. Reopening a claimant's
    # mutable path after checking its instances would allow file-swap substitution.
    with proof_path.open('rb') as stream:
        raw_proof = stream.read(1024 * 1024 + 1)
    if len(raw_proof) > 1024 * 1024:
        raise Rejected('Proof JSON exceeds the prototype size limit')
    proof = parse_proof(raw_proof)
    if not isinstance(proof, dict):
        raise Rejected('Proof JSON must be an object')
    instances = proof.get('instances')
    if (not isinstance(instances, list) or len(instances) != 1
            or not isinstance(instances[0], list) or len(instances[0]) != 4):
        raise Rejected('Unexpected authenticated public-input shape')
    fields = instances[0]
    if any(not isinstance(f,str) or re.fullmatch('[0-9a-f]{64}',f) is None for f in fields):
        raise Rejected('Noncanonical public field encoding')
    if fields[:2] != expected['commitments']:
        raise Rejected('Proof is about different draft commitments')
    zero, one = '00'*32, '01'+'00'*31
    if fields[2] != one or fields[3] not in (zero,one):
        raise Rejected('Proof does not establish supported, well-formed inputs')
    decision = int(fields[3] == one)
    payload = proof.get('proof')
    if (not isinstance(payload,list) or not 1 <= len(payload) <= 256*1024
            or any(type(v) is not int or not 0 <= v <= 255 for v in payload)):
        raise Rejected('Malformed proof bytes')
    if bundle.get('claimed_classification') != decision:
        raise Rejected('Claimed result differs from authenticated public input')
    started = time.perf_counter()
    try:
        with tempfile.TemporaryDirectory(prefix='revisionproof-verifier-') as private:
            snapshot = Path(private)/'proof.json'
            snapshot.write_bytes(raw_proof)
            snapshot.chmod(0o600)
            ok = ezkl.verify(str(snapshot), str(backend/'settings.json'), str(backend/'vk.key'),
                             srs_path=str(backend/'kzg17.srs'))
    except BaseException as e:
        if isinstance(e, Exception) or type(e).__name__ == 'PanicException':
            raise Rejected('Cryptographic verification failed') from e
        raise
    if not ok:
        raise Rejected('Cryptographic verification failed')
    return {'cryptographically_verified': True, 'classification': decision,
            'qualifies': decision == 1, 'verification_seconds':time.perf_counter()-started,
            'historical_evidence':'not evaluated by classification proof'}


def verify_bundle(bundle, backend, approved, expected, trusted_keys):
    """Legacy local-fixture interface. Chronology uses verify_classification."""
    check_receipts(bundle['receipts'], expected, trusted_keys)
    result = verify_classification(bundle, backend, approved, expected)
    result['historical_evidence'] = 'local signature fixtures only; no independent chronology'
    return result


async def generate_proof(a, b, backend, private_dir, proof_path):
    """All data remain local. private_dir contains plaintext synthetic test data."""
    backend, private_dir, proof_path = Path(backend), Path(private_dir), Path(proof_path)
    for encoded in (a,b):
        if len(encoded) != INPUT_SIZE or any(type(v) is not int for v in encoded):
            raise ValueError('Proof inputs must be exact integer-encoded draft tensors')
    private_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_dir.chmod(0o700)
    proof_path.parent.mkdir(parents=True, exist_ok=True)
    inputs, witness = private_dir/'input.json', private_dir/'witness.json'
    inputs.write_text(json.dumps({'input_data':[a,b]}))
    inputs.chmod(0o600)
    started = time.perf_counter()
    generated = ezkl.gen_witness(str(inputs), str(backend/'model.compiled'), str(witness))
    if inspect.isawaitable(generated):
        generated = await generated
    witness.chmod(0o600)
    witness_seconds = time.perf_counter()-started
    started = time.perf_counter()
    ezkl.prove(str(witness), str(backend/'model.compiled'), str(backend/'pk.key'),
               str(proof_path), srs_path=str(backend/'kzg17.srs'))
    proof_seconds = time.perf_counter()-started
    proof = json.loads(proof_path.read_text())
    return {'witness_seconds':witness_seconds,'proof_seconds':proof_seconds,
            'proof_json_bytes':proof_path.stat().st_size,
            'public_instances':proof['instances']}
