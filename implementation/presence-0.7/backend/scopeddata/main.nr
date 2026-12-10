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

// Absolute UTC minute and receipt-derived upper bound are public. Exact seconds are private.
fn main(credential: pub [u8;32], minute: pub u32, limit: pub u8, count: pub u8,
        tags: pub [u64;32], key: [u8;32], offsets: [u8;8]) {
    assert(count > 0); assert(count <= 8); assert(limit <= 59);
    let mut id = [0u8;33];
    id[0] = 1;
    for j in 0..32 { id[j+1] = key[j]; }
    assert(digest(id) == credential);
    for i in 0..8 {
        let used = i < count as u32;
        assert(if used { offsets[i] <= limit } else { offsets[i] == 0 });
        if (i > 0) & used { assert(offsets[i] > offsets[if i > 0 { i-1 } else { 0 }]); }
        let epoch = (minute as u64)*60 + offsets[i] as u64;
        let mut msg = [0u8;41];
        msg[0] = 2;
        for j in 0..32 { msg[j+1] = key[j]; }
        for j in 0..8 { msg[j+33] = (epoch >> ((56-8*j) as u64)) as u8; }
        let h = digest(msg);
        for j in 0..4 {
            let mut word = 0u64;
            for k in 0..8 { word = (word << 8) | h[8*j+k] as u64; }
            assert(tags[4*i+j] == if used { word } else { 0 });
        }
    }
}
