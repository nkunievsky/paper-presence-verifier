// Three full canonical frames. Private tiles may occupy either face position.
fn main(context: pub [u8; 32], recording: pub [u8; 32],
        blind: [u8; 32], frames: [[u8; 512]; 3]) {
    let mut transcript = [0u8; 1600];
    for i in 0..32 { transcript[i] = context[i]; transcript[i+32] = blind[i]; }
    for step in 0..3 {
        let mut passes = false;
        for lane in 0..2 {
            let mut tile = [0u8; 256];
            for j in 0..256 {
                tile[j] = frames[step][lane*256+j];
                transcript[64+512*step+lane*256+j] = tile[j];
            }
            let mut repeated = false;
            for old in 0..step {
                for other in 0..2 {
                    let mut equal = true;
                    for j in 0..256 { equal = equal & (tile[j] == frames[old][other*256+j]); }
                    repeated = repeated | equal;
                }
            }
            passes = passes | (classify(tile) & !repeated);
        }
        assert(passes);
    }
    assert(digest(transcript) == recording);
}
