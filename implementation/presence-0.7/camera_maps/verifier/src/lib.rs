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
    let Ok(receipt) = bincode::DefaultOptions::new().with_fixint_encoding()
        .with_limit(MAX as u64).reject_trailing_bytes().deserialize::<Receipt>(&bytes[32..]) else {return 0;};
    if !matches!(receipt.inner, InnerReceipt::Composite(_)) || receipt.journal.bytes.as_slice() != &bytes[..32] {return 0;}
    let hex = include_str!("../../image-id.txt").trim();
    let id = Digest::from_bytes(core::array::from_fn(|i| u8::from_str_radix(&hex[2*i..2*i+2], 16).unwrap()));
    u32::from(receipt.verify(id).is_ok())
}
