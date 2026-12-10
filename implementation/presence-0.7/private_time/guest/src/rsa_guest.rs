// The aligned blob is the Apache-2.0 modmul_4096 program from risc0-bigint2
// 1.4.6. The syscall ABI is from risc0-zkvm-platform. The VM constrains
// modular multiplication; the host's proposed result is private advice.
const SIZE: usize = include_bytes!("modmul_4096.blob").len();
#[repr(align(4))]
struct Aligned([u8; SIZE]);
static PROGRAM: Aligned = Aligned(*include_bytes!("modmul_4096.blob"));
type Words = [u32; 128];

fn multiply(lhs: &Words, rhs: &Words, modulus: &Words) -> Words {
    let mut result = [0; 128];
    unsafe {
        let header = PROGRAM.0.as_ptr().cast::<u32>();
        let nondeterministic = header.add(4);
        let verifier = nondeterministic.add(*header as usize);
        let constants = verifier.add(*header.add(1) as usize);
        let scratch = *header.add(3) * 4;
        core::arch::asm!(
            "sub sp, sp, {scratch}", "ecall", "add sp, sp, {scratch}",
            scratch = in(reg) scratch, in("t0") 6,
            in("t1") nondeterministic, in("t2") verifier, in("t3") constants,
            in("a0") header, in("a1") lhs.as_ptr(), in("a2") rhs.as_ptr(),
            in("a3") modulus.as_ptr(), in("a4") result.as_mut_ptr(),
        );
    }
    result
}

fn words(bytes: &[u8]) -> Words {
    assert_eq!(bytes.len(), 512);
    core::array::from_fn(|i| u32::from_be_bytes(bytes[508-4*i..512-4*i].try_into().unwrap()))
}

pub(super) fn exponentiate(signature: &[u8], key: &[u8]) -> [u8; 512] {
    assert!(signature < key);
    let base = words(signature);
    let modulus = words(key);
    let mut power = base;
    for _ in 0..16 { power = multiply(&power, &power, &modulus); }
    let result = multiply(&power, &base, &modulus);
    // The accelerator checks congruence. Enforce the unique reduced residue.
    let mut encoded = [0; 512];
    for (chunk, word) in encoded.rchunks_exact_mut(4).zip(result) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    assert!(encoded.as_slice() < key);
    encoded
}
