// Browser ABI. All inputs have fixed lengths; no caller-selected difficulty.
mod chia;
mod math;
mod error;
use math::Form;
use sha2::{Digest,Sha256};

static mut INPUT: [u8;232] = [0;232];
static mut OUTPUT: [u8;32] = [0;32];
#[no_mangle] pub extern "C" fn input() -> *mut u8 { core::ptr::addr_of_mut!(INPUT).cast() }
#[no_mangle] pub extern "C" fn output() -> *const u8 { core::ptr::addr_of!(OUTPUT).cast() }

fn seed(bytes: &[u8;232]) -> Option<[u8;32]> {
    let challenge = &bytes[..32];
    let d = chia::create_discriminant(challenge,1024).ok()?;
    let x = Form::generator(&d)?;
    let y = chia::deserialize_form(&d,&bytes[32..132]).ok()?;
    let proof = chia::deserialize_form(&d,&bytes[132..]).ok()?;
    if chia::serialize_form(&y,1024).ok()? != bytes[32..132] ||
       chia::serialize_form(&proof,1024).ok()? != bytes[132..] ||
       !chia::verify_wesolowski(&d,&x,&y,&proof,150_000_000).ok()? { return None; }
    let mut hash = Sha256::new();
    hash.update(b"Paper Presence/allocation draw/v2\0");
    hash.update(challenge);
    for n in [&y.a,&y.b] {
        let v = n.to_signed_bytes_be();
        let mut padded = [if n.sign()==num_bigint::Sign::Minus {255u8} else {0};128];
        let offset = padded.len().checked_sub(v.len())?;
        padded[offset..].copy_from_slice(&v);
        hash.update(padded);
    }
    Some(hash.finalize().into())
}
#[no_mangle] pub extern "C" fn check() -> u32 {
    match seed(unsafe {&*core::ptr::addr_of!(INPUT)}) {
        Some(s) => {unsafe { OUTPUT=s; } 1}, None => 0
    }
}
