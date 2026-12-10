// A deliberately narrow token profile. The reader's guest image pins the two verified
// leaf keys, certificate validity intersections, TSTInfo fields and signed attributes.
#[cfg(not(target_arch = "riscv32"))]
use crypto_bigint::{modular::runtime_mod::{DynResidue, DynResidueParams}, Encoding, U4096};
use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
struct Profile {
    prefix: &'static [u8], middle: &'static [u8], suffix: &'static [u8],
    attrs: &'static [u8], key: &'static [u8], digest_at: usize, time_at: usize,
    first: u64, last: u64,
}
include!("profiles.rs");

fn element<'a>(bytes: &mut &'a [u8], tag: u8) -> &'a [u8] {
    assert_eq!(bytes[0], tag);
    let first = bytes[1] as usize;
    let (header, len) = if first < 128 { (2, first) } else {
        let n = first - 128;
        assert!((1..=2).contains(&n) && bytes[2] != 0);
        let len = bytes[2..2+n].iter().fold(0usize, |a, b| a*256 + *b as usize);
        assert!(len >= 128);
        (2+n, len)
    };
    let (value, rest) = bytes[header..].split_at(len);
    *bytes = rest;
    value
}
fn digits(x: &[u8]) -> u64 {
    assert!(x.iter().all(u8::is_ascii_digit));
    x.iter().fold(0, |v,b| v*10 + u64::from(b-b'0'))
}
fn unix(date: &[u8]) -> u64 {
    assert!(date.len() >= 15 && date.last() == Some(&b'Z'));
    if date.len() > 15 {
        assert!(date[14] == b'.' && (17..=25).contains(&date.len()) &&
            date[15..date.len()-1].iter().all(u8::is_ascii_digit) && date[date.len()-2] != b'0');
    }
    let y=digits(&date[..4]); let m=digits(&date[4..6]); let d=digits(&date[6..8]);
    assert!((2026..=2041).contains(&y) && (1..=12).contains(&m));
    let months=[31,28+u64::from(y%4==0),31,30,31,30,31,31,30,31,30,31];
    assert!((1..=months[m as usize-1]).contains(&d));
    let days=(y-1970)*365+(y-1969)/4+months[..m as usize-1].iter().sum::<u64>()+d-1;
    let h=digits(&date[8..10]); let min=digits(&date[10..12]); let sec=digits(&date[12..14]);
    assert!(h<24 && min<60 && sec<60);
    days*86400+h*3600+min*60+sec
}
fn positive_integer(x:&[u8]) -> bool {
    !x.is_empty() && x[0]<128 && (x.len()==1 || x[0]!=0 || x[1]>=128)
}

#[cfg(target_arch = "riscv32")]
#[path = "rsa_guest.rs"]
mod rsa_guest;
#[cfg(target_arch = "riscv32")]
use rsa_guest::exponentiate;

#[cfg(not(target_arch = "riscv32"))]
fn exponentiate(sig: &[u8], key: &[u8]) -> [u8; 512] {
        let modulus = U4096::from_be_slice(key);
        assert_eq!(sig.len(), 512);
        let value = U4096::from_be_slice(sig);
        assert!(value < modulus);
        let base = DynResidue::new(&value,DynResidueParams::new(&modulus));
        let mut power = base;
        for _ in 0..16 { power = power.square(); }
        (power * base).retrieve().to_be_bytes()
}

pub fn authenticate(open: bool, imprint: &[u8;32], nonce: &[u8], info: &[u8], attrs: &[u8], sig: &[u8]) -> u64 {
    let p = if open { &OPEN } else { &FREE };
    let mut encoded = info;
    let mut content = element(&mut encoded, 0x30);
    assert!(encoded.is_empty());
    content = content.strip_prefix(p.prefix).unwrap().strip_prefix(imprint).unwrap();
    let serial = element(&mut content, 2);
    assert!(positive_integer(serial) && serial.len() <= 21);
    let issued = unix(element(&mut content, 24));
    assert!((p.first..=p.last).contains(&issued));
    content = content.strip_prefix(p.middle).unwrap();
    assert!(positive_integer(nonce) && nonce.len() <= 17);
    assert_eq!(element(&mut content, 2), nonce);
    assert_eq!(content, p.suffix);

    // The pinned DER SET fixes each OID, type, length, order, ESS leaf digest,
    // and number of attributes. Only the time and messageDigest octets vary.
    let mut expected = p.attrs.to_vec();
    assert_eq!(attrs.len(), expected.len());
    let time = &attrs[p.time_at..p.time_at+13];
    assert!(time[..12].iter().all(u8::is_ascii_digit) && time[12]==b'Z');
    expected[p.time_at..p.time_at+13].copy_from_slice(time);
    if open {
        expected[p.digest_at..p.digest_at+32].copy_from_slice(&Sha256::digest(info));
        assert_eq!(attrs, expected);
        let em = exponentiate(sig, p.key);
        // Exact EMSA-PKCS1-v1_5 SHA-256 encoding, exponent 65537.
        assert_eq!(&em[..2], &[0,1]);
        assert!(em[2..460].iter().all(|b| *b==255));
        assert_eq!(&em[460..480], &[0,48,49,48,13,6,9,96,134,72,1,101,3,4,2,1,5,0,4,32]);
        assert_eq!(&em[480..],Sha256::digest(attrs).as_slice());
    } else {
        expected[p.digest_at..p.digest_at+64].copy_from_slice(&Sha512::digest(info));
        assert_eq!(attrs, expected);
        VerifyingKey::from_sec1_bytes(p.key).unwrap()
            .verify_prehash(&Sha512::digest(attrs), &Signature::from_der(sig).unwrap()).unwrap();
    }
    issued
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(bytes: &[u8], open: bool, corrupt: bool) -> u64 {
        let imprint: &[u8; 32] = bytes[..32].try_into().unwrap();
        let mut rest = &bytes[32..];
        let mut blob = || {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let (value, tail) = rest[4..].split_at(len);
            rest = tail;
            value
        };
        let (nonce, info, attrs, sig) = (blob(), blob(), blob(), blob());
        let mut signature = sig.to_vec();
        if corrupt { *signature.last_mut().unwrap() ^= 1; }
        authenticate(open, imprint, nonce, info, attrs, &signature)
    }
    #[test]
    fn genuine_receipts_and_modified_signatures() {
        for (open, bytes, issued) in [
            (false, include_bytes!("../tests/freetsa.derparts").as_slice(), FREE_TIME),
            (true, include_bytes!("../tests/opentsa.derparts").as_slice(), OPEN_TIME),
        ] {
            assert_eq!(fixture(bytes, open, false), issued);
            assert!(std::panic::catch_unwind(|| fixture(bytes, open, true)).is_err());
        }
    }
    include!("../tests/times.rs");
}
