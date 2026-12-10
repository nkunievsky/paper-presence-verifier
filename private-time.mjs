import {verifyMapReceipt} from './map-receipt.mjs';

export const privateTimePolicy = 'private-utc-seconds-risc0-v1';
export const merkleTimePolicy='private-utc-seconds-merkle-noir-v2';
export const sampledTimePolicy="private-utc-seconds-sampled-v3";
export const isPrivateTime=policy=>policy===privateTimePolicy || policy===merkleTimePolicy || policy===sampledTimePolicy;
const encoder = new TextEncoder();
const bytes = hex => Uint8Array.from(hex.match(/../g), pair => parseInt(pair, 16));
const hash = async data => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
function uint32(value) {
  const word = new Uint8Array(4);
  new DataView(word.buffer).setUint32(0, value);
  return word;
}
function concat(parts) {
  const data = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let position = 0;
  for (const part of parts) {
    data.set(part, position);
    position += part.length;
  }
  return data;
}
const readers=new Map();
export async function checkPrivateTime(body, issuer, canonical, module) {
  const {nullifiers, credited_seconds, work_id, scoped_time: report} = body;
  const sampled=report.policy===sampledTimePolicy;
  const merkle=sampled || report.policy===merkleTimePolicy;
  if (body.kind === 'attendance-allocation-v1' && (body.finalized_at_precision !== 'utc-day' ||
      !Number.isSafeInteger(body.finalized_at) || body.finalized_at % 86400 !== 86399)) throw Error('Invalid private publication day.');
  if (Object.keys(report).sort().join(',') !== (sampled?'audit,credential,links_digest,order_commitment,policy,proof,root,statement':merkle?'credential,order_commitment,policy,proof,receipts':'credential,order_commitment,policy,proof') ||
      !isPrivateTime(report.policy) || !Array.isArray(nullifiers) || nullifiers.length !== credited_seconds ||
      !Number.isInteger(credited_seconds) || credited_seconds < 1 || credited_seconds > 800000 ||
      typeof work_id !== 'string' || work_id.length < 1 || work_id.length > 128 || /[^a-zA-Z0-9_-]/.test(work_id) ||
      body.camera_audit !== undefined || body.sampled_activity?.samples?.length ||
      [issuer,report.credential,report.order_commitment,...nullifiers].some(h => typeof h !== 'string' || h.length !== 64 || !/^[0-9a-f]{64}$/.test(h)) ||
      nullifiers.some((h,i) => i > 0 && h <= nullifiers[i-1])) throw Error('Invalid private recording evidence.');
  const context = body.kind === 'paper-contribution-v1'
    ? [report.policy,body.issuer.registry_id,work_id,'team-contribution-v1',body.paper,body.sequence]
    : [report.policy,body.registry_id,work_id,body.allocation_id,body.pdf_sha256];
  const work = encoder.encode(work_id);
  const runs = body.engagement?.runs ?? [];
  const spans = concat([uint32(runs.length),...runs.flatMap(run => {
    if (run.length!==2 && run.length!==3) throw Error('Invalid activity run.');
    const length=run[1]*(run.length===3?30:1);
    if (!Number.isSafeInteger(run[0]) || !Number.isSafeInteger(length) || run[0]<0 || length<=0 ||
        length>credited_seconds-run[0]) throw Error('Invalid private activity coverage.');
    return [uint32(run[0]),uint32(length)];
  })]);
  let prefix=encoder.encode('paper-presence/private-time/risc0/v1');
  if(sampled) {
    if(typeof report.links_digest!=='string' || report.links_digest.length!==64 || !/^[0-9a-f]{64}$/.test(report.links_digest)) throw Error('Invalid checkpoint-binding digest.');
    const {checkSampledTime}=await import('./sampled-time.js');
    await checkSampledTime(body,issuer,canonical);
    prefix=concat([encoder.encode('paper-presence/private-time/merkle/v2'),bytes(report.links_digest)]);
  } else if(merkle) {
    if(!Array.isArray(report.receipts) || report.receipts.length>credited_seconds) throw Error('Invalid private receipt count.');
    const {checkReceipt}=await import('./receipt-time.js');
    const links=[];
    let previous='';
    for(const group of report.receipts) {
      const chunk=await checkReceipt(group);
      if(chunk[0]<=previous) throw Error('Unordered checkpoint evidence.');
      previous=chunk[0];
      links.push(...chunk);
    }
    if(links.length>credited_seconds || new Set(links).size!==links.length) throw Error('Repeated or excess receipt bindings.');
    prefix=concat([encoder.encode('paper-presence/private-time/merkle/v2'),await hash(concat(links.sort().map(bytes)))]);
  }
  const journal = await hash(concat([prefix,
    bytes(report.credential),bytes(issuer),uint32(work.length),work,await hash(encoder.encode(canonical(context))),
    uint32(credited_seconds),await hash(encoder.encode(canonical(nullifiers))),bytes(report.order_commitment),await hash(spans)]));
  if (typeof report.proof !== 'string' || report.proof.length !== 524288) throw Error('Invalid private proof size.');
  if (!module) {
    const name=merkle?'merkle-time':'private-time';
    if(!readers.has(name)) readers.set(name,fetch(new URL('./circuits/'+name+'.wasm',import.meta.url)).then(r=>r.arrayBuffer()).then(b=>WebAssembly.compile(b)));
    module=await readers.get(name);
  }
  verifyMapReceipt(module, journal, Uint8Array.from(atob(report.proof), c => c.charCodeAt(0)), "private recording-time");
  return sampled ? report.audit.openings.length : credited_seconds;
}
