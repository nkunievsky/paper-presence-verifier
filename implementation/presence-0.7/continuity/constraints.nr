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

fn opening<let N: u32>(salt: [u8; 32], source: [u8; N]) -> [u8; 32] {
    // The protocol and the length of the salt are fixed by the signed descriptor.
    let mut bytes = [0u8; N+32];
    for i in 0..32 { bytes[i] = salt[i]; }
    for i in 0..N { bytes[32+i] = source[i]; }
    digest(bytes)
}

fn blinded<let N: u32>(bytes: [u8; N], salt: [u8; 16]) -> [u8; 32] {
    let mut input = [0u8; N+16];
    for i in 0..N { input[i] = bytes[i]; }
    for i in 0..16 { input[N+i] = salt[i]; }
    digest(input)
}

fn json_string<let N: u32, let M: u32>(source: [u8; N], encoded: [u8; M]) {
    let mut j = 0u32;
    for i in 0..N {
        let c = source[i];
        assert((c >= 32) | (c == 9) | (c == 10) | (c == 13));
        let escape = (c == 34) | (c == 92) | (c < 32);
        if escape { assert(encoded[j] == 92); j += 1; }
        let value = if c == 9 { 116 } else if c == 10 { 110 } else if c == 13 { 114 } else { c };
        assert(encoded[j] == value);
        j += 1;
    }
    assert(j == M);
}
