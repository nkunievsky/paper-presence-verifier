// Offline counterpart to work_audit.py and sample_plan.py.
import {checkSampledSecondProof} from './continuity/honk.js';
import {checkTimestampSignature} from './receipt-time.js';
const encoder = new TextEncoder();
const policy = 'pp-sampled-time-chiavdf-150m-1pct-95-v2';
const hash = async data => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
const hex = data => Array.from(data, value=>value.toString(16).padStart(2,'0')).join('');
function bytes(text) {
  if (typeof text !== 'string' || text.length !== 64 || !/^[0-9a-f]{64}$/.test(text)) throw Error('Invalid sampled-time digest.');
  return Uint8Array.from(text.match(/../g), pair=>parseInt(pair,16));
}
function concat(...parts) {
  const result=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));
  let offset=0;
  for (const p of parts) {result.set(p,offset);offset+=p.length;}
  return result;
}
function uint64(n) {
  const buf=new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0,BigInt(n));
  return buf;
}
function keys(obj, names) {
  if (!obj || Object.keys(obj).sort().join(',') !== names) throw Error('Invalid sampled-time evidence fields.');
}
export function sampleSize(n) {
  if (!Number.isSafeInteger(n) || n<1) throw Error('Invalid sampled edition size.');
  const bad=Math.ceil(n/100);
  let numerator=1n, denominator=1n;
  for (let i=0;i<n;i++) {
    numerator*=BigInt(n-bad-i);
    denominator*=BigInt(n-i);
    if (20n*numerator<=denominator) return i+1;
  }
  throw Error('Invalid audit population.');
}
async function samplePositions(n, seed, count) {
  const prefix=concat(encoder.encode('paper-presence/audit-1pct-95/v1\0'),seed,uint64(n));
  const size=1n<<256n, remaining=new Map(), indices=[];
  let counter=0;
  for(let i=0;i<count;i++) {
    const width=BigInt(n-i), limit=size-size%width;
    let value;
    do {value=BigInt('0x'+hex(await hash(concat(prefix,uint64(counter++)))));} while(value>=limit);
    const slot=Number(value%width),last=n-i-1;
    indices.push(remaining.get(slot)??slot);
    remaining.set(slot,remaining.get(last)??last);
  }
  return indices.sort((a,b)=>a-b);
}
let puzzleModule;
async function checkedSeed(challenge, receipt) {
  keys(receipt,'proof,steps');
  if(receipt.steps!==150000000 || typeof receipt.proof!=='string' || receipt.proof.length!==268)
    throw Error('Invalid delay puzzle difficulty or size.');
  const wire=atob(receipt.proof);
  if(wire.length!==200 || btoa(wire)!==receipt.proof) throw Error('Invalid puzzle encoding.');
  puzzleModule??=fetch(new URL('./circuits/time-puzzle.wasm',import.meta.url)).then(r=>r.arrayBuffer()).then(b=>WebAssembly.compile(b));
  const wasm=new WebAssembly.Instance(await puzzleModule).exports;
  new Uint8Array(wasm.memory.buffer,wasm.input(),232).set(concat(challenge,Uint8Array.from(wire,c=>c.charCodeAt(0))));
  if(wasm.check()!==1) throw Error('Allocation delay puzzle failed.');
  return new Uint8Array(wasm.memory.buffer,wasm.output(),32).slice();
}
export async function checkSampledTime(body, issuer, canonical) {
  const {audit,root,credential,statement}=body.scoped_time, markers=body.nullifiers, n=markers.length;
  const count=sampleSize(n);
  keys(audit,'claim,openings,policy,puzzle');
  if (body.kind!=='attendance-allocation-v1' || statement!=='Audit puzzle solved.' || audit.policy!==policy ||
      !Array.isArray(audit.openings) || audit.openings.length!==count ||
      typeof body.allocation_id!=='string' || body.allocation_id.length<1 || body.allocation_id.length>128 ||
      /[^A-Za-z0-9_-]/.test(body.allocation_id) || typeof body.work_id!=='string' ||
      body.work_id.length!==36 || /[^A-Za-z0-9_-]/.test(body.work_id)) throw Error('Invalid sampled allocation.');
  const binary=new Uint8Array(n*32);
  for(let i=0;i<n;i++) binary.set(bytes(markers[i]),32*i);
  bytes(root);bytes(body.pdf_sha256);
  const header={allocation_id:body.allocation_id,credential,issuer,work_id:body.work_id,pdf_sha256:body.pdf_sha256,
    root,count:n,markers_sha256:hex(await hash(binary)),policy};
  const commitment=await hash(encoder.encode(canonical(header)));
  if(audit.claim!==hex(commitment)) throw Error('Puzzle belongs to a different allocation.');
  const positions=await samplePositions(n,await checkedSeed(commitment,audit.puzzle),count);
  const depth=Math.ceil(Math.log2(n));
  for (const [i,item] of audit.openings.entries()) {
    keys(item,'leaf,path,position,proof,signature,signed_digest');
    const position=positions[i];
    if(item.position!==position || !Array.isArray(item.path) || item.path.length!==depth) throw Error('Incorrect sampled position.');
    const leaf=bytes(item.leaf);
    let node=leaf;
    for(let level=0;level<depth;level++) {
      const sibling=bytes(item.path[level]);
      node=await hash((position>>level)&1 ? concat([1],sibling,node) : concat([1],node,sibling));
    }
    if(hex(node)!==root) throw Error('Incorrect sampled allocation path.');
    checkTimestampSignature(item.signed_digest,item.signature);
    const fields=concat(bytes(credential),bytes(issuer),encoder.encode(body.work_id),bytes(markers[position]),bytes(item.signed_digest),leaf);
    await checkSampledSecondProof(item.proof,fields);
  }
  return count;
}
