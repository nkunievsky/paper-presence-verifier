"""RFC3161 receipts: external acquisition and offline pinned-trust verification.

Only a 32-byte SHA256 imprint and a fresh nonce are submitted. OpenSSL/LibreSSL
validates CMS signatures, certificate purpose/chain and request correspondence.
This prototype has no automatic CRL/OCSP retrieval; its output says so explicitly.
"""
from __future__ import annotations
import hashlib
import secrets
import subprocess
import tempfile
import urllib.request
from datetime import timedelta, timezone
from pathlib import Path

from asn1crypto import cms, pem, tsp, x509
from .protocol import Rejected

MAX_RECEIPT_BYTES = 1024 * 1024


def bounded_der(raw, kind):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_RECEIPT_BYTES:
        raise Rejected('Timestamp DER exceeds size limit or is empty')
    try:
        value = kind.load(raw, strict=True)
        if value.dump(force=True) != raw:
            raise Rejected('Timestamp must use canonical DER')
        return value
    except (ValueError, TypeError, KeyError) as e:
        raise Rejected('Malformed timestamp DER') from e


def request_der(digest, policy_oid=None):
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError('Timestamp request needs exactly a SHA256 digest')
    fields={'version':'v1','message_imprint':{'hash_algorithm':{'algorithm':'sha256'},
            'hashed_message':digest},'nonce':secrets.randbits(128),'cert_req':True}
    if policy_oid is not None: fields['req_policy']=policy_oid
    return tsp.TimeStampReq(fields).dump()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Rejected('Timestamp endpoint redirect rejected')


def submit(request, endpoint, timeout=20):
    """Endpoint comes from operator configuration, never from a receipt."""
    if not endpoint.startswith('https://'):
        raise ValueError('Timestamp submission requires an explicit HTTPS endpoint')
    bounded_der(request,tsp.TimeStampReq)
    req=urllib.request.Request(endpoint,data=request,method='POST',
                               headers={'Content-Type':'application/timestamp-query',
                                        'Accept':'application/timestamp-reply'})
    opener=urllib.request.build_opener(NoRedirect())
    with opener.open(req,timeout=timeout) as response:
        raw=response.read(MAX_RECEIPT_BYTES+1)
    bounded_der(raw,tsp.TimeStampResp)
    return raw


def _imprint(value, digest):
    imprint=value['message_imprint']
    if imprint['hash_algorithm']['algorithm'].native != 'sha256' or imprint['hashed_message'].native != digest:
        raise Rejected('Timestamp imprint does not match checkpoint')


def _open_tsa_cms_command(openssl, path, token, trust, directory):
    """Open TSA sends a leaf and an ESSCertIDv2; macOS LibreSSL ts only supports v1."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.x509 import load_der_x509_certificate

    chain = (Path(directory) / trust['intermediates_file']).read_bytes()
    if hashlib.sha256(chain).hexdigest() != trust['intermediates_sha256']:
        raise Rejected('Timestamp intermediate certificate digest mismatch')
    issuers = [der for _, _, der in pem.unarmor(chain, multiple=True)]
    signed = token['content']
    sid = signed['signer_infos'][0]['sid']
    leaves = [c.chosen for c in signed['certificates'] if c.name == 'certificate'
              and sid.name == 'issuer_and_serial_number'
              and c.chosen.issuer == sid.chosen['issuer']
              and c.chosen.serial_number == sid.chosen['serial_number'].native]
    if len(leaves) != 1:
        raise Rejected('Expected one identifiable Open TSA signer')
    leaf = leaves[0]
    # Restrict this profile to the approved TSA issuing CA beneath the general root.
    try:
        load_der_x509_certificate(leaf.dump()).verify_directly_issued_by(load_der_x509_certificate(issuers[0]))
    except InvalidSignature as exc:
        raise Rejected('Incorrect Open TSA issuing certificate') from exc
    ess = [a for a in signed['signer_infos'][0]['signed_attrs']
           if a['type'].native == 'signing_certificate_v2']
    expected = bytes.fromhex('3026302430220420') + hashlib.sha256(leaf.dump()).digest()
    if len(ess) != 1 or len(ess[0]['values']) != 1 or ess[0]['values'][0].dump() != expected:
        raise Rejected('Invalid Open TSA signing certificate binding')
    if 'extended_key_usage' not in leaf.critical_extensions or leaf.extended_key_usage_value.native != ['time_stamping']:
        raise Rejected('Expected a dedicated timestamp signing certificate')
    # The CMS certificate bag is unsigned. Supply the reader's intermediates and
    # keep the exact signed content, signed attributes and signature from the token.
    signed['certificates'] = [cms.CertificateChoices(name='certificate', value=cert)
                              for cert in [leaf, *(x509.Certificate.load(der) for der in issuers)]]
    (path/'token.der').write_bytes(token.dump())
    gen_time = signed['encap_content_info']['content'].parsed['gen_time'].native
    return [openssl,'cms','-verify','-binary','-inform','DER','-in',str(path/'token.der'),
            '-CAfile',str(path/'root.pem'),'-CApath',str(path),'-purpose','timestampsign',
            '-attime',str(int(gen_time.timestamp())),'-out',str(path/'verified-content')]


def verify_receipt(digest, request, response, trust, trust_directory, openssl='openssl'):
    """Trust policy/root must be chosen independently of a claimant's attachment.

    Issuance time bounds are conditional on this signer's clock/accuracy policy.
    No local file time or unverified JSON date participates in the result.
    """
    if not isinstance(digest,bytes) or len(digest)!=32:
        raise Rejected('Expected checkpoint digest is not SHA256')
    query=bounded_der(request,tsp.TimeStampReq)
    token=bounded_der(response,tsp.TimeStampResp)
    try:
        if query['version'].native!='v1' or query['nonce'].native is None:
            raise Rejected('A version-one nonce-bearing request is required')
        _imprint(query,digest)
        if token['status']['status'].native not in ('granted','granted_with_mods'):
            raise Rejected('Timestamp authority did not grant request')
        signed=token['time_stamp_token']['content']
        if len(signed['signer_infos'])!=1:
            raise Rejected('Exactly one timestamp signer is required')
        content=signed['encap_content_info']
        if content['content_type'].native!='tst_info':
            raise Rejected('Unexpected timestamp content type')
        info=content['content'].parsed
        if info['version'].native!='v1':raise Rejected('Unexpected timestamp version')
        _imprint(info,digest)
        if info['nonce'].native!=query['nonce'].native:
            raise Rejected('Timestamp nonce mismatch')
        policy=info['policy'].dotted
        if policy not in trust['accepted_policy_oids']:
            raise Rejected('Unaccepted timestamp policy OID')
        requested=query['req_policy'].native
        if requested is not None and requested!=policy:
            raise Rejected('Requested timestamp policy changed')
    except (ValueError, TypeError, KeyError) as e:
        if isinstance(e,Rejected):raise
        raise Rejected('Malformed timestamp structure') from e
    root_path=Path(trust_directory)/trust['root_file']
    # Never use a claimant-supplied root or substitute system trust roots.
    root=root_path.read_bytes()
    if hashlib.sha256(root).hexdigest()!=trust['root_sha256']:
        raise Rejected('Timestamp trust root digest mismatch')
    with tempfile.TemporaryDirectory(prefix='revisionproof-timestamp-') as directory:
        p=Path(directory)
        for name,raw in [('request.tsq',request),('response.tsr',response),('root.pem',root)]:
            (p/name).write_bytes(raw)
        command=[openssl,'ts','-verify','-queryfile',str(p/'request.tsq'),
                 '-in',str(p/'response.tsr'),'-CAfile',str(p/'root.pem'),'-CApath',str(p)]
        if trust.get('id') == 'open-tsa-eu':
            command = _open_tsa_cms_command(openssl, p, token['time_stamp_token'], trust, trust_directory)
        checked=subprocess.run(command,capture_output=True,timeout=20)
        if checked.returncode:
            raise Rejected('RFC3161 signature, certificate, or request verification failed')
    # Only interpret signed times AFTER verification of the exact DER snapshot.
    generated=info['gen_time'].native
    if generated.tzinfo is None:
        raise Rejected('Timestamp lacks timezone')
    generated=generated.astimezone(timezone.utc)
    accuracy=info['accuracy'].native
    if accuracy is None:
        microseconds=trust.get('missing_accuracy_microseconds')
        origin='accepted-policy' if microseconds is not None else 'unknown'
    else:
        seconds=accuracy.get('seconds') or 0
        millis=accuracy.get('millis')
        micros=accuracy.get('micros')
        if (seconds<0 or any(value is not None and not 1<=value<=999 for value in (millis,micros))):
            raise Rejected('Invalid timestamp accuracy')
        microseconds=seconds*1000000+(millis or 0)*1000+(micros or 0)
        origin='signed-token'
    if microseconds is not None and (type(microseconds) is not int or microseconds<0):
        raise Rejected('Invalid trusted accuracy policy')
    try:
        delta=None if microseconds is None else timedelta(microseconds=microseconds)
        lower=None if delta is None else (generated-delta).isoformat()
        upper=None if delta is None else (generated+delta).isoformat()
    except (OverflowError,ValueError) as e:
        raise Rejected('Timestamp accuracy interval is out of range') from e
    return {'status':'verified_rfc3161','witness':trust['id'],'policy_oid':policy,
            'serial':str(info['serial_number'].native),'issued_at':generated.isoformat(),
            'accuracy_microseconds':microseconds,'accuracy_source':origin,
            'issuance_lower':lower,'issuance_upper':upper,'checkpoint_existed_by':upper,
            'response_sha256':hashlib.sha256(response).hexdigest(),
            'trust_root_sha256':trust['root_sha256'],
            'revocation_status':'not checked; prototype verifies signature, chain and certificate validity',
            'guarantee':'Receipt issuance bounds under accepted TSA clock policy; not draft creation or labor time'}
