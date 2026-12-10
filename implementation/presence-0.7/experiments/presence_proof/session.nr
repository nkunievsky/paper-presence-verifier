// The complete canonical camera observation is a 32x16 grayscale frame stored
// as two adjacent 16x16 tiles. Neither model accepts a supplied crop or verdict.
global STEPS: u32 = 16;
global TILE: u32 = 256;
global ROW: u32 = 8 + TILE * 2;

fn absdiff(a: i32, b: i32) -> i32 {
    if a >= b { a - b } else { b - a }
}

fn classify(pixels: [u8; TILE]) -> bool {
    let mut face = FACE_BIAS;
    for k in 0..64 {
        let i = (k/8)*32 + 2*(k%8);
        let pooled = (pixels[i] as u32 + pixels[i+1] as u32 +
                      pixels[i+16] as u32 + pixels[i+17] as u32)/4;
        face += FACE_WEIGHTS[k] * pooled as i32;
    }
    let mut pad = PAD_BIAS;
    for y in 0..14 {
        for x in 0..14 {
            let i = (y+1)*16+x+1;
            let c = pixels[i] as i32;
            let n = pixels[i-16] as i32;
            let e = pixels[i+1] as i32;
            let s = pixels[i+16] as i32;
            let w = pixels[i-1] as i32;
            let pattern = (n >= c) as u32 + 2*((e >= c) as u32) +
                          4*((s >= c) as u32) + 8*((w >= c) as u32);
            let q = 19*(2*(y/7)+x/7);
            pad += PAD_WEIGHTS[q+pattern]
                 + PAD_WEIGHTS[q+16]*(absdiff(n,s)+absdiff(e,w))
                 + PAD_WEIGHTS[q+17]*absdiff(n+s+e+w,4*c) + PAD_WEIGHTS[q+18]*c;
        }
    }
    (face > 0) & (pad > 0)
}

fn main(context: pub [u8; 32], recording: pub [u8; 32], seconds: pub u32,
        blind: [u8; 32], rows: [[u8; ROW]; STEPS]) {
    let mut transcript = [0u8; 64 + ROW * STEPS];
    for i in 0..32 { transcript[i] = context[i]; transcript[32+i] = blind[i]; }
    let mut previous = 0u32;
    let mut streak = 0u32;
    let mut counted_until = 0u32;
    let mut total = 0u32;
    let mut seen = [[[0 as Field; 9]; 2]; STEPS];
    for i in 0..STEPS {
        let row = rows[i];
        for j in 0..ROW { transcript[64+i*ROW+j] = row[j]; }
        let t = (row[0] as u32)*16777216 + (row[1] as u32)*65536 + (row[2] as u32)*256 + row[3] as u32;
        assert(t <= 86400000);
        if i > 0 { assert(t >= previous + 650); }
        if i == 0 { assert(t == 0); }
        assert((row[4] <= 1) & (row[5] <= 1));
        let focused = (row[4] == 1) & (row[5] == 1) & ((row[6] as u32)*256 + row[7] as u32 < 2500);
        let mut passing_face = false;
        for lane in 0..2 {
            let start = 8 + lane*TILE;
            let mut pixels = [0u8; TILE];
            let mut fingerprint = [0 as Field; 9];
            for j in 0..TILE {
                pixels[j] = row[start+j];
                fingerprint[j/31] = fingerprint[j/31]*256 + pixels[j] as Field;
            }
            let mut repeat = false;
            for old in 0..i {
                for tile in 0..2 { repeat = repeat | (seen[old][tile] == fingerprint); }
            }
            seen[i][lane] = fingerprint;
            passing_face = passing_face | (classify(pixels) & !repeat);
        }
        if (t - previous > 2500) | !focused | !passing_face { streak = 0; }
        if focused & passing_face { streak += 1; }
        if streak == 3 { counted_until = (t+999)/1000; }
        if (streak > 3) & (t/1000 > counted_until) {
            total += t/1000 - counted_until;
            counted_until = t/1000;
        }
        previous = t;
    }
    assert(digest(transcript) == recording);
    assert(total == seconds);
}
