import {canonical} from '../verify.js?v=continuity-1';
import {checkHonk} from './honk.js';
const runtime=new URL('./runtime/',import.meta.url);
const binary=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const decoder=new TextDecoder('utf-8',{fatal:true});
const require=(ok,msg)=>{if(!ok) throw Error(msg);};
let python, sigstore;
async function loadPolicy() {
  const {loadPyodide}=await import('./runtime/pyodide.mjs');
  const py=await loadPyodide({indexURL:runtime.href});
  for(const file of ['policy.py','plan.py']){
    const r=await fetch(new URL(file,import.meta.url));
    require(r.ok,'Could not load the continuity verification policy.');
    py.runPython(await r.text());
  }
  return py;
}
async function loadSigstore(){
  await import('./runtime/wasm_exec.js');
  const go=new globalThis.Go();
  const r=await fetch(new URL('witness.wasm',runtime));
  require(r.ok,'Could not load the witness verifier.');
  const {instance}=await WebAssembly.instantiate(await r.arrayBuffer(),go.importObject);
  void go.run(instance);
  return globalThis.verifyWitnessBundle;
}
function policy(py,expression,obj){
  py.globals.set('input_json',JSON.stringify(obj));
  try{return py.runPython(expression+'(unique_json(input_json))');}
  finally{py.globals.delete('input_json');}
}
async function witness(proof,repo,signature) {
  const evidence=proof.github_witness;
  require(evidence?.repository===repo && /^[1-9][0-9]*$/.test(evidence.run) && /^[1-9][0-9]*$/.test(evidence.repository_id),'Witness run identity mismatch.');
  const checkBundle=await (sigstore??=loadSigstore());
  const records={};
  for(const name of ['ready','receipt']){
    const bytes=binary(evidence.artifacts[name+'.json']), bundle=binary(evidence.artifacts[name+'.sigstore.json']);
    require(bytes.length<=256000 && bundle.length<=256000,'Witness artifact exceeds the protocol limit.');
    const error=checkBundle(bytes,decoder.decode(bundle),repo,evidence.repository_id,evidence.run);
    require(error==='','GitHub witness attestation failed. '+error);
    records[name]=JSON.parse(decoder.decode(bytes));
    if(name==='ready')records.digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
  }
  const {ready,receipt,digest}=records;
  require(ready.purpose==='paper-presence-continuity-v1' && receipt.purpose===ready.purpose &&
    ready.repository===repo && ready.repository_id===evidence.repository_id && ready.run_id===evidence.run &&
    ready.run_attempt==='1' && receipt.run_id===ready.run_id && receipt.run_attempt===ready.run_attempt &&
    receipt.notary_key===ready.notary_key && ready.provider===proof.session.body.provider &&
    receipt.ready_sha256===digest && canonical(receipt.session)===canonical(proof.session),'Witness receipt does not authenticate this API session.');
  await signature(ready.notary_key,proof.session.signature,proof.session.body);
}
export async function verifyLink(p,trust,signature,progress){
  const py=await (python??=loadPolicy());
  const endorsements=JSON.parse(policy(py,'(lambda p: json.dumps(plan_link(p)))',p));
  for(const e of endorsements) await signature(trust.public_key,e.signature,e.body);
  const c=p.continuity;
  if(c.base_certificate) await signature(trust.public_key,c.base_certificate.signature,c.base_certificate.payload);
  for(const proof of c.comparisons){
    progress('Checking GitHub witness for '+proof.model+'…');
    await witness(proof,c.github_repository,signature);
    const source=policy(py,'circuit',proof);
    const body=proof.session.body;
    await checkHonk(source,proof.proof,[...proof.source_commitments,body.sent,body.received],progress);
  }
  return {provider:c.provider,model:c.model,comparisons:c.comparisons.length};
}
