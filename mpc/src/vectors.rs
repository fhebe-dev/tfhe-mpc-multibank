//! RFC 8032 section 7.1 test 1: public verification data only, no private seed.
fn public_bytes<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[index * 2..index * 2 + 2], 16).expect("fixed public RFC vector");
    }
    out
}
#[test]
fn rfc8032_public_signature_vector() {
    let public = public_bytes::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = public_bytes::<64>(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"));
    let key = ed25519_dalek::VerifyingKey::from_bytes(&public).expect("fixed public RFC key");
    let sig = ed25519_dalek::Signature::from_bytes(&signature);
    assert!(key.verify_strict(b"", &sig).is_ok());
    assert!(key.verify_strict(b"changed", &sig).is_err());
}
