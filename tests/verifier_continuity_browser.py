"""Run inner-verifier rejection tests in a real worker against a GitHub-witnessed QA chain."""
import argparse
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

worker = """
onmessage = async ({data: {url,payload}}) => {
 const {verifyLink} = await import(url+'continuity/check.js');
 const {signature,defaultTrust} = await import(url+'verify.js');
 const changes = {
   'wrong selected history': p=>{p.continuity.draws.push(0)},
   'wrong source': p=>{p.continuity.comparisons[0].source_commitments[0]='00'.repeat(32)},
   'wrong requested model': p=>{p.continuity.model='different-model'},
   'swapped GitHub bundle': p=>{const a=p.continuity.comparisons[0].github_witness.artifacts;a['receipt.sigstore.json']=a['ready.sigstore.json']},
   'wrong workflow run': p=>{p.continuity.comparisons[0].github_witness.run='1'},
   'changed Noir proof': p=>{const a=p.continuity.comparisons[0]; const raw=atob(a.proof);
        a.proof=btoa(String.fromCharCode(raw.charCodeAt(0)^1)+raw.slice(1))},
 };
 for (const [name,change] of Object.entries(changes)) {
   const p=structuredClone(payload);change(p);
   try {await verifyLink(p,defaultTrust,signature,()=>{});}
   catch(e) {postMessage({name,error:e.message});continue}
   postMessage({name,accepted:true});
 }
 postMessage({done:true});
};
"""
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("url"); ap.add_argument("certificate",type=Path)
    args=ap.parse_args()
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel="chrome")
        page=browser.new_page()
        page.goto(args.url)
        results=page.evaluate("""({script,payload})=>new Promise((resolve,reject)=>{
            const w=new Worker(URL.createObjectURL(new Blob([script],{type:'text/javascript'})));
            const results=[];
            w.onerror=e=>reject(Error(e.message));
            w.onmessage=({data})=>{if(data.done){w.terminate();resolve(results)}else results.push(data)};
            w.postMessage({url:new URL('./',location.href).href,payload});
        })""",dict(script=worker,payload=json.loads(args.certificate.read_bytes())["payload"]))
        assert len(results)==6 and all("error" in r for r in results),results
        expected=["Historical comparisons","certified manuscripts","certified manuscripts","attestation failed","attestation failed","proof"]
        for result,reason in zip(results,expected):
            assert reason.lower() in result["error"].lower(),result
            print("Rejected",result["name"])
        browser.close()
if __name__=="__main__": main()
