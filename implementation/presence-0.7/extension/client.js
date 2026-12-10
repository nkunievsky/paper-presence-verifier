'use strict';
const http = require('http');
const crypto = require('crypto');
function request(base, token, route, data, timeout = 150000) {
  const large = route.startsWith('/api/source-archive?') || route.startsWith('/api/artifact?') ||
    ['/api/finalize','/api/link-finalized'].includes(route);
  const limit = (large ? 128 : 24) * 1024 * 1024;
  return new Promise((resolve, reject) => {
    const url = new URL(route, base);
    if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1') return reject(new Error('Only the local prototype registry is supported'));
    const body = data === undefined ? null : Buffer.from(JSON.stringify(data));
    const req = http.request(url, {method: body ? 'POST' : 'GET', headers: {
      Authorization: `Bearer ${token}`, ...(body ? {'Content-Type': 'application/json', 'Content-Length': body.length} : {})
    }}, response => {
      let size = 0; const chunks = [];
      response.on('data', chunk => { size += chunk.length; if (size > limit) req.destroy(new Error('Registry response exceeds limit')); else chunks.push(chunk); });
      response.on('end', () => { try { const parsed = JSON.parse(Buffer.concat(chunks).toString());
        if (response.statusCode !== 200) {
          const error = new Error(parsed.error || `Registry error ${response.statusCode}`);
          error.statusCode = response.statusCode;
          reject(error);
        } else resolve(parsed);
      } catch (error) { reject(error); } });
      response.on('error', reject);
    });
    req.setTimeout(timeout, () => req.destroy(new Error('Registry request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
function canonical(value) {
  function sorted(v) {
    if (Array.isArray(v)) return v.map(sorted);
    if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map(k => [k, sorted(v[k])]));
    return v;
  }
  return JSON.stringify(sorted(value)).replace(/[\u007f-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}
function verifyCertificate(cert, pdf, trust) {
  const p = cert.payload;
  if (!p || p.registry_id !== trust.registry_id || p.kind !== 'attendance-allocation-v1' ||
      p.proof_type !== 'ed25519-registry-receipt' || p.zero_knowledge !== false) throw new Error('Unaccepted registry or certificate type');
  const key = crypto.createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(trust.public_key, 'hex')]), format: 'der', type: 'spki'});
  if (!crypto.verify(null, Buffer.from(canonical(p)), key, Buffer.from(cert.signature, 'hex'))) throw new Error('Registry signature is invalid');
  if (crypto.createHash('sha256').update(pdf).digest('hex') !== p.pdf_sha256) throw new Error('PDF bytes do not match this certificate');
  if (!Array.isArray(p.nullifiers) || (!p.nullifiers.length && !p.team) || new Set(p.nullifiers).size !== p.nullifiers.length ||
      p.credited_seconds !== p.nullifiers.length || p.nullifiers.some(n => typeof n !== 'string' || !/^[a-f0-9]{64}$/.test(n))) throw new Error('Invalid time accounting');
  return p;
}
module.exports = {request, verifyCertificate, canonical};

