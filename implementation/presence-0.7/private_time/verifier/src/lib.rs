use bincode::Options;
use risc0_zkvm::{sha::Digest, InnerReceipt, Receipt};
const MAX: usize = 4 * 1024 * 1024;
static mut INPUT: [u8; MAX + 32] = [0; MAX + 32];

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast()
}

#[no_mangle]
pub extern "C" fn verify(len: usize) -> u32 {
    if len == 0 || len > MAX { return 0; }
    let bytes = unsafe { core::slice::from_raw_parts(input_ptr(), len + 32) };
    if len != 384 * 1024 { return 0; }
    let size = u32::from_be_bytes(bytes[32..36].try_into().unwrap()) as usize;
    if size > len-4 || bytes[36+size..].iter().any(|x| *x != 0) {return 0;}
    let Ok(receipt) = bincode::DefaultOptions::new().with_fixint_encoding()
        .with_limit(MAX as u64).reject_trailing_bytes().deserialize::<Receipt>(&bytes[36..36+size]) else {return 0;};
    let InnerReceipt::Succinct(inner) = &receipt.inner else { return 0; };
    if inner.control_id.to_string() != "be90046f2f27635c10f4b440c21cec1ab9be7c0ceedbcb771be8e62a47b6ef4a" || receipt.journal.bytes.as_slice() != &bytes[..32] {return 0;}
    #[cfg(feature="merkle")]
    let hex=include_str!("../../merkle-image-id.txt").trim();
    #[cfg(not(feature="merkle"))]
    let hex = include_str!("../../image-id.txt").trim();
    let id = Digest::from_bytes(core::array::from_fn(|i| u8::from_str_radix(&hex[2*i..2*i+2], 16).unwrap()));
    u32::from(receipt.verify(id).is_ok())
}
