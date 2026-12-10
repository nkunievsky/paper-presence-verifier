#![no_std]
#![no_main]
extern crate alloc;
use alloc::{format, vec, vec::Vec};
use core::{alloc::{GlobalAlloc, Layout}, arch::global_asm, panic::PanicInfo};
use sha2::{Digest, Sha256};
mod receipt;
#[cfg(feature="merkle")]
mod fast_sha;
#[cfg(feature="merkle")]
use fast_sha::Sha as Stream;
#[cfg(not(feature="merkle"))]
type Stream = Sha256;

global_asm!(include_str!("../../../experiments/presence_proof/original_heads/boot.S"));
global_asm!(include_str!("../../../camera_maps/syscall.S"));
extern "C" {
    static _end:u8;
    fn camera_call(op:u32,a:usize,b:usize,c:usize,d:usize,e:usize,f:usize,g:usize)->usize;
}
struct Bump;
static mut NEXT:usize=0;
unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout:Layout)->*mut u8 {
        let start=NEXT.max(core::ptr::addr_of!(_end) as usize);
        let aligned=(start+layout.align()-1)&!(layout.align()-1);
        NEXT=aligned.checked_add(layout.size()).unwrap();
        assert!(NEXT < 0x0c000000);
        aligned as *mut u8
    }
    unsafe fn dealloc(&self,_:*mut u8,_:Layout) {}
}
#[global_allocator] static HEAP:Bump=Bump;
#[panic_handler] fn panic(_: &PanicInfo)->! {unsafe { camera_call(0,256,0,0,0,0,0,0); } loop {}}
fn read(out:&mut [u8]) {
    for buf in out.chunks_mut(1024) {
        let n=buf.len();
        assert_eq!(unsafe{camera_call(2,buf.as_mut_ptr() as usize,n,b"risc0_zkvm_platform::syscall::nr::SYS_READ\0".as_ptr() as usize,0,n,0,12)},n);
    }
}
struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self,n:usize)->&'a [u8]{let (a,b)=self.0.split_at(n); self.0=b; a}
    fn num(&mut self)->u32{u32::from_be_bytes(self.take(4).try_into().unwrap())}
    fn blob(&mut self,max:usize)->&'a [u8]{let n=self.num() as usize; assert!(n<=max); self.take(n)}
}
#[cfg(feature="merkle")]
fn hash(bytes:&[u8])->[u8;32]{fast_sha::parts(&[bytes])}
#[cfg(not(feature="merkle"))]
fn hash(bytes:&[u8])->[u8;32]{Sha256::digest(bytes).into()}
fn hex(b:&[u8;32])->[u8;64] {
    let alphabet=b"0123456789abcdef"; let mut out=[0u8;64];
    for (i,v) in b.iter().enumerate(){out[2*i]=alphabet[(v>>4) as usize];out[2*i+1]=alphabet[(v&15) as usize];} out
}
fn tag_list(list:&[[u8;32]])->[u8;32]{
    let mut h=Stream::new();h.update(b"[");
    for (i,t) in list.iter().enumerate(){if i>0{h.update(b",");} h.update(b"\"");h.update(hex(t));h.update(b"\"");}
    h.update(b"]");h.finalize().into()
}
fn text(b:&[u8])->&str{core::str::from_utf8(b).unwrap()}
fn prove(inp:&mut Input)->[u8;32] {
    let key=inp.take(32);
    let mut identity=Stream::new(); identity.update([1]);identity.update(key);
    let cred:[u8;32]=identity.finalize().into();
    let issuer:&[u8;32]=inp.take(32).try_into().unwrap();
    let work=inp.blob(128);
    assert!(!work.is_empty() && work.iter().all(|b| b.is_ascii_alphanumeric() || *b==b'-' || *b==b'_'));
    let context=inp.take(32);
    let blind=inp.take(32);
    let n=inp.num();
    assert!((1..=800000).contains(&n));
    let mut tags=Vec::with_capacity(n as usize);
    let mut order=Stream::new();order.update(b"paper-presence/private-order/v1");order.update(blind);
    let mut previous=None;
    let mut gaps=Vec::new();
    #[cfg(feature="merkle")]
    let mut external=Vec::new();
    #[cfg(feature="merkle")]
    let mut saw_tree=false;
    while tags.len()<n as usize {
        let scheme=inp.take(1)[0];assert!(scheme<=1);
        let open=scheme==1;
        let encoding=inp.take(1)[0];
        #[cfg(not(feature="merkle"))]
        assert!(encoding<=1);
        assert!(encoding<=2 && (!open || encoding!=1));
        #[cfg(feature="merkle")]
        { saw_tree |= encoding == 2; }
        let policy=match encoding {1=>"utc-second-sha256-freetsa-honk-v1",2=>"utc-second-sha256-merkle-audit-v1",_=>"utc-second-sha256-rfc3161-honk-v2"};
        let minute=inp.num();let start=u64::from(minute)*60;
        let recording:&[u8;32]=inp.take(32).try_into().unwrap();
        let offsets=inp.blob(60);assert!(!offsets.is_empty() && tags.len()+offsets.len()<=n as usize);
        let first=tags.len();
        for o in offsets {
            let e=start+u64::from(*o);
            assert!(*o<60 && previous.map_or(true,|p| p<e));
            if previous.is_some_and(|p| p + 1 != e) { gaps.push(tags.len() as u32); }
            previous=Some(e);
            let mut h=Stream::new();h.update([2]);h.update(key);h.update(e.to_be_bytes());
            let tag:[u8;32]=h.finalize().into();order.update(tag);tags.push(tag);
        }
        #[cfg(feature="merkle")]
        let list=if encoding==2 {fast_sha::root(&tags[first..],offsets,recording)}else{tag_list(&tags[first..])};
        #[cfg(not(feature="merkle"))]
        let list=tag_list(&tags[first..]);
        let entry=format!("{{\"credential\":\"{}\",\"issuer\":\"{}\",\"markers_sha256\":\"{}\",\"minute\":{},\"policy\":\"{}\",\"recording_commitment\":\"{}\",\"work\":\"{}\"}}",
            text(&hex(&cred)),text(&hex(issuer)),text(&hex(&list)),minute,policy,text(&hex(recording)),text(work));
        #[cfg(feature="merkle")]
        match inp.take(1)[0] {
            0=>{},
            1=>{
                assert!(open);
                external.push(fast_sha::parts(&[b"PP/time/receipt/v2",&hash(entry.as_bytes()),&minute.to_be_bytes(),&offsets[offsets.len()-1..]]));
                continue;
            },
            _=>panic!()
        }
        let g=receipt::authenticate(open,&hash(entry.as_bytes()),inp.blob(17),inp.blob(2048),inp.blob(512),inp.blob(512));
        assert!(previous.unwrap()<g && g<=start+75);
    }
    // Public HMM run indices refer to this private chronological sequence.
    let spans=inp.0;
    let count=inp.num();
    assert!(count<=n);
    let mut end=0;
    for _ in 0..count {
        let start=inp.num();
        let length=inp.num();
        assert!(start>=end && length>0 && start<=n && length<=n-start);
        end=start+length;
        let next=gaps.partition_point(|gap| *gap<=start);
        assert!(gaps.get(next).map_or(true, |gap| *gap>=end));
    }
    assert!(inp.0.is_empty());tags.sort_unstable();
    assert!(tags.windows(2).all(|pair|pair[0]!=pair[1]));
    let mut h=Stream::new();
    #[cfg(not(feature="merkle"))]
    h.update(b"paper-presence/private-time/risc0/v1");
    #[cfg(feature="merkle")]
    {
        h.update(b"paper-presence/private-time/merkle/v2");
        // Tiny historical list checkpoints can otherwise yield a distinguishable single-segment receipt.
        // New trees already span multiple 2^17-cycle segments.
        if !saw_tree && n < 128 {
            unsafe { core::arch::asm!("2: addi {i}, {i}, -1", "bnez {i}, 2b",
                                      i = inout(reg) 70000u32 => _, options(nomem, nostack)); }
        }
        external.sort_unstable();
        assert!(external.windows(2).all(|a|a[0]!=a[1]));
        let mut links=Stream::new();
        for item in external {links.update(item);}
        h.update(links.finalize());
    }
    h.update(cred);h.update(issuer);
    h.update((work.len() as u32).to_be_bytes());h.update(work);h.update(context);h.update(n.to_be_bytes());
    h.update(tag_list(&tags));h.update(order.finalize());h.update(hash(spans));h.finalize().into()
}
#[no_mangle] pub extern "C" fn guest_main()->! {
    let mut length=0u32;
    read(unsafe{core::slice::from_raw_parts_mut((&mut length as *mut u32).cast(),4)});
    let len=u32::from_be(length) as usize;
    assert!(len<=32*1024*1024);
    // All syscall buffers start at a word-aligned address.
    let mut words=vec![0u32;(len+3)/4];
    let data=unsafe{core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8,len)};
    read(data);
    let journal=prove(&mut Input(data));
    unsafe{camera_call(2,0,0,b"risc0_zkvm_platform::syscall::nr::SYS_WRITE\0".as_ptr() as usize,3,journal.as_ptr() as usize,32,16);}
    let mut output=[0u8;98];output[..32].copy_from_slice(&hash(b"risc0.Output"));output[32..64].copy_from_slice(&hash(&journal));output[96]=2;
    let claim=hash(&output);
    unsafe{camera_call(0,0,claim.as_ptr() as usize,0,0,0,0,0);} loop{}
}
