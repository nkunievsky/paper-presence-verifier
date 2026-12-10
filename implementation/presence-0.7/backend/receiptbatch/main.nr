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
global FIRST:u64=1775291937;
global LAST:u64=1838363937;
global INFO_TEMPLATE:[u8;205]=[48, 129, 202, 2, 1, 1, 6, 10, 43, 6, 1, 4, 1, 131, 205, 77, 1, 1, 48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 24, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 90, 48, 3, 2, 1, 1, 1, 1, 255, 2, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 160, 85, 164, 83, 48, 81, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 68, 69, 49, 20, 48, 18, 6, 3, 85, 4, 10, 12, 11, 111, 112, 101, 110, 45, 116, 115, 97, 46, 101, 117, 49, 44, 48, 42, 6, 3, 85, 4, 3, 12, 35, 111, 112, 101, 110, 45, 116, 115, 97, 46, 101, 117, 32, 84, 83, 65, 32, 83, 105, 103, 110, 105, 110, 103, 32, 67, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101];
global ATTR_TEMPLATE:[u8;167]=[49, 129, 164, 48, 26, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 3, 49, 13, 6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4, 48, 28, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 5, 49, 15, 23, 13, 50, 54, 49, 50, 48, 57, 50, 50, 51, 50, 51, 48, 90, 48, 47, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 4, 49, 34, 4, 32, 255, 131, 188, 121, 237, 100, 204, 148, 196, 147, 200, 34, 175, 17, 147, 29, 223, 33, 81, 221, 134, 201, 116, 11, 253, 224, 108, 229, 182, 86, 208, 106, 48, 55, 6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 47, 49, 40, 48, 38, 48, 36, 48, 34, 4, 32, 205, 165, 37, 63, 48, 56, 92, 224, 247, 6, 125, 47, 181, 26, 23, 38, 195, 219, 95, 115, 160, 42, 14, 237, 226, 76, 232, 104, 205, 148, 151, 212];
fn check(link:[u8;32], signed_digest:[u8;32], checkpoint:[u8;32],
        minute:u32, last:u8, serial:[u8;3], date:[u8;14], nonce:[u8;17], signing_time:[u8;12]) {
    assert(last<60);
    let mut opening=[0;55];
    let prefix:[u8;18]=[80, 80, 47, 116, 105, 109, 101, 47, 114, 101, 99, 101, 105, 112, 116, 47, 118, 50];
    for i in 0..18 {opening[i]=prefix[i];}
    for i in 0..32 {opening[18+i]=checkpoint[i];}
    for i in 0..4 {opening[50+i]=(minute>>((3-i)*8)) as u8;}
    opening[54]=last;
    assert(digest(opening)==link);
    let last_epoch=(minute as u64)*60+(last as u64);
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

}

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
