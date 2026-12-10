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
