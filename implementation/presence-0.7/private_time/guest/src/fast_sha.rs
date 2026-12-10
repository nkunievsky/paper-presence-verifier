// Feed aligned blocks to the zkVM's constrained SHA-256 accelerator.
// Copy one block at a time to keep allocator usage independent of message size.
pub struct Sha {
    state: [u32; 8],
    block: [u32; 16],
    used: usize,
    size: u64,
}
impl Sha {
    pub fn new() -> Self {
        Self { state:[0x67e6096a,0x85ae67bb,0x72f36e3c,0x3af54fa5,0x7f520e51,0x8c68059b,0xabd9831f,0x19cde05b],
            block:[0;16], used:0, size:0 }
    }
    pub fn update(&mut self, value: impl AsRef<[u8]>) {
        let mut data=value.as_ref();
        self.size+=data.len() as u64;
        while !data.is_empty() {
            let block=unsafe {core::slice::from_raw_parts_mut(self.block.as_mut_ptr().cast::<u8>(),64)};
            let n=(64-self.used).min(data.len());
            block[self.used..self.used+n].copy_from_slice(&data[..n]);
            data=&data[n..];self.used+=n;
            if self.used==64 {
                let mut out=[0u32;8];
                unsafe {super::camera_call(3,out.as_mut_ptr() as usize,self.state.as_ptr() as usize,
                    block.as_ptr() as usize,block[32..].as_ptr() as usize,1,0,0);}
                self.state=out;self.used=0;
            }
        }
    }
    pub fn finalize(mut self)->[u8;32] {
        let bits=(self.size*8).to_be_bytes();
        self.update([128]);let zeros=(120-self.used)%64;
        self.update(&[0u8;64][..zeros]);
        self.update(bits);
        assert!(self.used==0);
        unsafe {core::mem::transmute(self.state)}
    }
}
pub fn parts(inputs:&[&[u8]])->[u8;32] {
    let mut h=Sha::new();
    for input in inputs {h.update(input);}
    h.finalize()
}
pub fn root(tags:&[[u8;32]],offsets:&[u8],recording:&[u8;32])->[u8;32] {
    let mut nodes=[[0u8;32];64];
    let mut pos=0;
    for (i,node) in nodes.iter_mut().enumerate() {
        if pos<offsets.len() && usize::from(offsets[pos])==i {
            *node=parts(&[&[3],&tags[pos]]);pos+=1;
        } else {*node=parts(&[&[4],recording,&[i as u8]]);}
    }
    assert_eq!(pos,offsets.len());
    let mut n=64;
    while n>1 {
        n/=2;
        for i in 0..n {nodes[i]=parts(&[&[5],&nodes[2*i],&nodes[2*i+1]]);}
    }
    nodes[0]
}
