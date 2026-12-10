// SHA-256 over an exactly sized input using the Noir standard compression primitive.
fn digest<let N: u32>(input: [u8; N]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let blocks = (N + 72) / 64;
    for b in 0..blocks {
        let mut w = [0u32; 16];
        for k in 0..64 {
            let i = 64*b+k;
            let byte: u8 = if i < N { input[i] } else if i == N { 128 }
                else if i >= blocks*64-4 { ((N*8) >> ((blocks*64-1-i)*8)) as u8 } else { 0 };
            w[k/4] = (w[k/4] << 8) | (byte as u32);
        }
        h = std::hash::sha256_compression(w, h);
    }
    let mut result = [0u8; 32];
    for i in 0..32 { result[i] = (h[i/4] >> (8*(3-i%4))) as u8; }
    result
}

// As in scopeddata/main.nr, use the SHA-256 compression primitive. A private length
// selects the state after the final padded block. Every occupancy uses the same circuit.
fn digest_prefix<let N:u32>(msg:[u8;N], length:u32) -> [u8;32] {
    assert(length<=N);
    let mut h:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let end=((length+72)/64)*64;
    for b in 0..(N+72)/64 {
        let mut w=[0u32;16];
        for j in 0..64 {
            let i=b*64+j;
            let c=if i<length {if i<N {msg[i]} else {0}}
                else if i==length {128}
                else if (i/64+1==end/64) & (j>=60) {((length*8)>>((63-j)*8)) as u8}
                else {0};
            w[j/4]=(w[j/4]<<8) | c as u32;
        }
        let next=std::hash::sha256_compression(w,h);
        if b*64<end {h=next;}
    }
    let mut out=[0;32];
    for i in 0..32 {out[i]=(h[i/4]>>(8*(3-i%4))) as u8;}
    out
}
// Replaced constants are derived from the approved Open TSA profile and public work-ID length.
// The signature on signed_digest is checked separately under the independently pinned key.
global ENTRY_TEMPLATE: [u8;440] = [123, 34, 99, 114, 101, 100, 101, 110, 116, 105, 97, 108, 34, 58, 34, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 34, 44, 34, 105, 115, 115, 117, 101, 114, 34, 58, 34, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 73, 34, 44, 34, 109, 97, 114, 107, 101, 114, 115, 95, 115, 104, 97, 50, 53, 54, 34, 58, 34, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 34, 44, 34, 109, 105, 110, 117, 116, 101, 34, 58, 49, 50, 51, 52, 53, 54, 55, 56, 44, 34, 112, 111, 108, 105, 99, 121, 34, 58, 34, 117, 116, 99, 45, 115, 101, 99, 111, 110, 100, 45, 115, 104, 97, 50, 53, 54, 45, 109, 101, 114, 107, 108, 101, 45, 97, 117, 100, 105, 116, 45, 118, 49, 34, 44, 34, 114, 101, 99, 111, 114, 100, 105, 110, 103, 95, 99, 111, 109, 109, 105, 116, 109, 101, 110, 116, 34, 58, 34, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 82, 34, 44, 34, 119, 111, 114, 107, 34, 58, 34, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 87, 34, 125];
global INFO_TEMPLATE: [u8;205] = [48, 129, 202, 2, 1, 1, 6, 10, 43, 6, 1, 4, 1, 131, 205, 77, 1, 1, 48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 24, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 90, 48, 3, 2, 1, 1, 1, 1, 255, 2, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 160, 85, 164, 83, 48, 81, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 68, 69, 49, 20, 48, 18, 6, 3, 85, 4, 10, 12, 11, 111, 112, 101, 110, 45, 116, 115, 97, 46, 101, 117, 49, 44, 48, 42, 6, 3, 85, 4, 3, 12, 35, 111, 112, 101, 110, 45, 116, 115, 97, 46, 101, 117, 32, 84, 83, 65, 32, 83, 105, 103, 110, 105, 110, 103, 32, 67, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101];
global ATTR_TEMPLATE: [u8;167] = [49, 129, 164, 48, 26, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 3, 49, 13, 6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4, 48, 28, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 5, 49, 15, 23, 13, 50, 54, 49, 50, 48, 57, 50, 50, 51, 50, 51, 48, 90, 48, 47, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 4, 49, 34, 4, 32, 255, 131, 188, 121, 237, 100, 204, 148, 196, 147, 200, 34, 175, 17, 147, 29, 223, 33, 81, 221, 134, 201, 116, 11, 253, 224, 108, 229, 182, 86, 208, 106, 48, 55, 6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 47, 49, 40, 48, 38, 48, 36, 48, 34, 4, 32, 205, 165, 37, 63, 48, 56, 92, 224, 247, 6, 125, 47, 181, 26, 23, 38, 195, 219, 95, 115, 160, 42, 14, 237, 226, 76, 232, 104, 205, 148, 151, 212];
global AUDITS:u32=1;
global CAP:u32=60;
global WORK_LEN:u32=36;
global FIRST:u64=1775291937;
global LAST:u64=1838363937;
global FIELD_START:[u32;4]=[15, 91, 175, 328];
global MINUTE_START:u32=250;
global WORK_START:u32=402;

fn utc_digit(c: u8) -> u32 {
    assert(c >= 48); assert(c <= 57); (c - 48) as u32
}
fn decimal_pair(d: [u8; 14], i: u32) -> u32 {
    utc_digit(d[i])*10 + utc_digit(d[i+1])
}
fn unix_time(d: [u8; 14]) -> u64 {
    let year = decimal_pair(d,0)*100 + decimal_pair(d,2);
    let month = decimal_pair(d,4); let day = decimal_pair(d,6);
    let hour = decimal_pair(d,8); let minute = decimal_pair(d,10); let second = decimal_pair(d,12);
    assert(year >= 2026); assert(year <= 2041); assert(month>=1); assert(month<=12);
    let leap = (year%4==0) as u32;
    let months: [u32;12] = [31,28+leap,31,30,31,30,31,31,30,31,30,31];
    assert(day>=1); assert(day<=months[month-1]);
    assert(hour<24); assert(minute<60); assert(second<60);
    let mut days = (year-1970)*365 + (year-1969)/4 + day-1;
    for i in 0..12 { if i+1<month { days += months[i]; } }
    (days as u64)*86400 + (hour*3600+minute*60+second) as u64
}
fn hex_char(value:u8) -> u8 { if value<10 {48+value} else {87+value} }
fn hex32(v:[u8;32]) -> [u8;64] {
    let mut out=[0;64];
    for i in 0..32 {out[2*i]=hex_char(v[i]>>4);out[2*i+1]=hex_char(v[i]&15);}
    out
}
fn main(credential: pub [u8;32], issuer: pub [u8;32], work: pub [u8;WORK_LEN],
        markers: pub [[u8;32];AUDITS], signed_digest: pub [u8;32], leaves: pub [[u8;32];AUDITS],
        key:[u8;32], minute:u32, offsets:[u8;AUDITS], recording:[u8;32], inner_paths:[[[u8;32];6];AUDITS], serial:[u8;3], date:[u8;14], nonce:[u8;17], signing_time:[u8;12]) {
    let mut id=[0;33]; id[0]=1;
    for i in 0..32 {id[i+1]=key[i];}
    assert(digest(id)==credential);
    
    let mut last_epoch=0u64;
    for k in 0..AUDITS {
        let offset=offsets[k];assert(offset<60);
        for j in 0..k {assert(offsets[j]!=offset);}
        let epoch=(minute as u64)*60+(offset as u64);
        let mut message=[0;41];message[0]=2;
        for i in 0..32 {message[i+1]=key[i];}
        for i in 0..8 {message[33+i]=(epoch>>(((7-i)*8) as u64)) as u8;}
        assert(digest(message)==markers[k]);
        if epoch>last_epoch {last_epoch=epoch;}
    }
        let mut list_hash=[0;32];
    for audit in 0..AUDITS {
        let mut msg=[0;33];msg[0]=3;
        for i in 0..32 {msg[1+i]=markers[audit][i];}
        let mut node=digest(msg);
        for level in 0..6 {
            let right=((offsets[audit]>>(level as u8))&1)==1;
            let other=inner_paths[audit][level];let mut parent=[0;65];parent[0]=5;
            for j in 0..32 {
                parent[1+j]=if right {other[j]} else {node[j]};
                parent[33+j]=if right {node[j]} else {other[j]};
            }
            node=digest(parent);
        }
        if audit==0 {list_hash=node;} else {assert(list_hash==node);}
    }

    let mut entry=ENTRY_TEMPLATE;
    let fields=[hex32(credential),hex32(issuer),hex32(list_hash),hex32(recording)];
    for k in 0..4 {for j in 0..64 {entry[FIELD_START[k]+j]=fields[k][j];}}
    assert(minute>=10000000);assert(minute<100000000);
    let mut quotient=minute;
    for i in 0..8 {entry[MINUTE_START+7-i]=48+(quotient%10) as u8;quotient=quotient/10;}
    for i in 0..WORK_LEN {
        let w=work[i];assert(((w>=48) & (w<=57)) | ((w>=65) & (w<=90)) | ((w>=97) & (w<=122)) | (w==45) | (w==95));
        entry[WORK_START+i]=w;
    }
    let checkpoint=digest(entry);
    let mut info=INFO_TEMPLATE;
    for i in 0..32 {info[37+i]=checkpoint[i];}
    assert(serial[0]<128);assert((serial[0]!=0) | (serial[1]>=128));
    for i in 0..3 {info[71+i]=serial[i];}
    for i in 0..14 {info[76+i]=date[i];}
    assert(nonce[0]<128);assert((nonce[0]!=0) | (nonce[1]>=128));
    for i in 0..17 {info[101+i]=nonce[i];}
    let issued=unix_time(date);assert(issued>=FIRST);assert(issued<=LAST);
    assert(last_epoch<issued);assert(issued<=(minute as u64)*60+75);
    let mut attrs=ATTR_TEMPLATE;let content_hash=digest(info);
    for i in 0..12 {let _digit=utc_digit(signing_time[i]);attrs[48+i]=signing_time[i];}
    for i in 0..32 {attrs[78+i]=content_hash[i];}
    assert(digest(attrs)==signed_digest);

    for k in 0..AUDITS {
    let mut leaf_msg=[0;65];
    for i in 0..32 {leaf_msg[1+i]=markers[k][i];leaf_msg[33+i]=checkpoint[i];}
    let leaf=digest(leaf_msg);
    assert(leaf==leaves[k]);
    }
}
