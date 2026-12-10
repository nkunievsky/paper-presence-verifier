// Verify the RSA signature over the digest authenticated as a public input to Noir.
// Web Crypto's message API hashes again, so check the exact PKCS#1 v1.5 encoding.
import {checkReceiptProof,checkReceiptBatchProof} from './continuity/honk.js';
const modulus = BigInt('0xd2621b458b2d986ec0ca792c98e19ebd87e90b89e176b03fc426b1ebe9141c9e74b9e700c2c86510debf1af6ec16126da03a106916a35191a14e015e171d355ec47f1777a7e5e0b46c1e7e2c7d04c8284cd5947f18a32a99b006b7fb49ba76a720415d43dd463596b08c685b0b4e1df4576aba1b793d9bd260ce07af8c88447b8c9cb0b4f64f12a949b0a1750294cdf00cd2bb6c434a2ee425ef2170a85e1d4a7ae86c995582538733ad14501e26f7b489ba695e944c5f0ccbafc702f782c4a1f9f9f61bc9418b9563ba486f29064de9ecacafdfdad95d4847b02a36b170468d56b3da0f09359cce18fda22feb79e69a5fb329ae24dbe23113078140d9b8af0a98cac3bf79d531674ef3c6669b11485e30086f05d147f280b9fcbcc478dcb69392563ba91c404e91c118e99440cf796031a652fe467dd075caf4090b2943ccc0f318569d69a31fc266d4563f6dcfceba4eeabbdd77502c19f9041dd83bd30bbd12f3d02edeee30755fb190d67e12af0dcf79a7e2bc6da7f1b4e25ba560b5906c2a6b74ec5215b2a0f1ce525e5dd3c040e67f13fc36184f898bdcff4feff090cd1bd216a7bfc78506ef1f4bb98cfa04fc332915355a38168e1930657977556611fdbd8cd05b8c44d244af77ab1a418279a99976b89d7b28a9bc0d8ab042544c241c9b7acfa9eb96260ae9c390b0a8d975393864b8e99e25a9e47375f5bedfc901');
const digestInfo = '3031300d060960864801650304020105000420';
const hex = b => Array.from(b, c=>c.toString(16).padStart(2,'0')).join('');
function checkMember(item) {
  if (!item || ![item.link,item.signed_digest].every(x=>typeof x==='string' && /^[0-9a-f]{64}$/.test(x) && x.length===64) ||
      typeof item.signature!=='string' || item.signature.length!==684) throw Error('Invalid checkpoint evidence.');
  checkTimestampSignature(item.signed_digest,item.signature);
}
export function checkTimestampSignature(signedDigest, signature) {
  if(typeof signedDigest!=='string' || signedDigest.length!==64 || !/^[0-9a-f]{64}$/.test(signedDigest) ||
      typeof signature!=='string' || signature.length!==684) throw Error('Invalid timestamp signature fields.');
  const sig=Uint8Array.from(atob(signature), c=>c.charCodeAt(0));
  if(sig.length!==512) throw Error('Invalid timestamp signature size.');
  const base=BigInt('0x'+hex(sig));
  if(base>=modulus) throw Error('Invalid timestamp signature.');
  let value=base;
  for(let i=0;i<16;i++) value=value*value%modulus;
  value=value*base%modulus;
  const expected='0001'+'ff'.repeat(458)+'00'+digestInfo+signedDigest;
  if(value.toString(16).padStart(1024,'0')!==expected) throw Error('Timestamp signature failed.');
}

const byteFields = text => text.match(/../g).map(pair=>parseInt(pair,16));
export async function checkReceipt(group) {
  if (!group || typeof group !== 'object') throw Error('Invalid receipt group.');
  if (Object.hasOwn(group,'members')) {
    const items=group.members;
    if (Object.keys(group).sort().join(',')!=='members,proof' || !Array.isArray(items) ||
        items.length<1 || items.length>8) throw Error('Invalid receipt batch.');
    for (const [i,item] of items.entries()) {
      if (!item || Object.keys(item).sort().join(',')!=='link,signature,signed_digest' ||
          (i>0 && item.link<=items[i-1].link)) throw Error('Invalid batch member.');
      checkMember(item);
    }
    const padded=[...items,...Array(8-items.length).fill(items.at(-1))];
    const fields=['link','signed_digest'].flatMap(key=>padded.flatMap(item=>byteFields(item[key])));
    await checkReceiptBatchProof(group.proof, fields);
    return items.map(item=>item.link);
  }
  if (Object.keys(group).sort().join(',')!=='link,proof,signature,signed_digest') throw Error('Invalid receipt.');
  checkMember(group);
  await checkReceiptProof(group.proof,byteFields(group.link+group.signed_digest));
  return [group.link];
}
