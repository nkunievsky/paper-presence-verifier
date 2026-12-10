"""Generate the fixed Noir relation for the pinned Open TSA token representation."""
import json
import ast
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
profile = (root/'private_time/guest/src/profiles.rs').read_text().split('pub const OPEN:')[1]
def field(name):
    return bytes(ast.literal_eval(re.search(rf'\b{name}: &(\[[\d, ]+\])', profile)[1]))
inner = field('prefix') + bytes(32) + b'\x02\x03' + bytes(3) + b'\x18\x0f' + bytes(14) + b'Z' + field('middle') + b'\x02\x11' + bytes(17) + field('suffix')
info = b'\x30\x81'+bytes([len(inner)])+inner
attrs = field('attrs')
assert len(info)==205 and len(attrs)==167 and info[69:71]==b'\2\3'
sha=(root/'backend/scopeddata/main.nr').read_text().split('// Absolute UTC')[0]
sample=(root/'experiments/sampled_time/sample.nr.in').read_text()
date=sample[sample.index('fn utc_digit'):sample.index('fn hex_char')]
timechecks=sample[sample.index('    let mut info='):sample.index('    for k in 0..AUDITS {\n    let mut leaf_msg')]
bounds=re.search(r'first: (\d+), last: (\d+)',profile).groups()
domain=b'PP/time/receipt/v2'
main=f'''fn main(link:pub [u8;32], signed_digest:pub [u8;32], checkpoint:[u8;32],
        minute:u32, last:u8, serial:[u8;3], date:[u8;14], nonce:[u8;17], signing_time:[u8;12]) {{
    assert(last<60);
    let mut opening=[0;{len(domain)+37}];
    let prefix:[u8;{len(domain)}]={list(domain)};
    for i in 0..{len(domain)} {{opening[i]=prefix[i];}}
    for i in 0..32 {{opening[{len(domain)}+i]=checkpoint[i];}}
    for i in 0..4 {{opening[{len(domain)+32}+i]=(minute>>((3-i)*8)) as u8;}}
    opening[{len(domain)+36}]=last;
    assert(digest(opening)==link);
    let last_epoch=(minute as u64)*60+(last as u64);
'''
out=root/'backend/receiptdata/main.nr'
out.write_text(sha+date+f'global FIRST:u64={bounds[0]};\nglobal LAST:u64={bounds[1]};\n'
    +f'global INFO_TEMPLATE:[u8;205]={list(info)};\nglobal ATTR_TEMPLATE:[u8;167]={list(attrs)};\n'
    +main+timechecks+'}\n')
(out.parent/"profile.json").write_text(json.dumps(dict(info=info.hex(), attrs=attrs.hex(), modulus=field("key").hex()), separators=(",",":"))+"\n")

# Eight independent receipt checks share one proof; the public arrays are flattened
# in this order so both reader implementations reconstruct the same field vector.
batch = root/'backend/receiptbatch'
batch.mkdir(exist_ok=True)
common = out.read_text().replace("fn main(link:pub [u8;32], signed_digest:pub [u8;32]", "fn check(link:[u8;32], signed_digest:[u8;32]")
(batch/'main.nr').write_text(common + """
fn main(links:pub [u8;256], digests:pub [u8;256], checkpoint:[[u8;32];8],
        minute:[u32;8], last:[u8;8], serial:[[u8;3];8], date:[[u8;14];8],
        nonce:[[u8;17];8], signing_time:[[u8;12];8]) {
    for i in 0..8 {
        let mut link=[0;32];
        let mut signed_digest=[0;32];
        for j in 0..32 {link[j]=links[32*i+j];signed_digest[j]=digests[32*i+j];}
        check(link,signed_digest,checkpoint[i],minute[i],last[i],serial[i],date[i],nonce[i],signing_time[i]);
    }
}
""")
