//! Tests for the OAuth login secret derivation. Kept in a separate file so
//! production code carries no literal key material.
use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// RFC 4231 test cases 1, 2, 3, 4, 6 and 7 (5 is the truncated-tag case).
/// These are published test vectors, safe to check in.
#[test]
fn hmac_matches_rfc_4231() {
    let cases: [(&[u8], &[u8], &str); 6] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            &std::array::from_fn::<u8, 25, _>(|i| i as u8 + 1),
            &[0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than \
              block-size data. The key needs to be hashed before being used by the HMAC \
              algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];
    for (key, message, expected) in cases {
        assert_eq!(hex(&hmac_sha256(key, &[message])), expected);
        let (head, tail) = message.split_at(message.len() / 2);
        assert_eq!(hex(&hmac_sha256(key, &[head, tail])), expected);
    }
}

/// The two sides of the key-hashing threshold: 64 bytes is used as is.
/// Published vectors computed with another HMAC implementation, no live keys.
#[test]
fn hmac_key_is_hashed_only_past_one_block() {
    assert_eq!(
        hex(&hmac_sha256(&[b'k'; 64], &[b"x"])),
        "f91c4c403625fb06910ef93999265bbd2d62baeaec6ff36455498cc124fe3e66"
    );
    assert_eq!(
        hex(&hmac_sha256(&[b'k'; 65], &[b"x"])),
        "75092ca3ee2b307470c227697b42b3e65376aa3bae98fb5a1f7b7536daa9588a"
    );
}

/// Public fixture vectors from before the derivation change: pending logins
/// must survive a rolling deploy, including for keys longer than an HMAC block.
#[test]
fn derived_secrets_match_pre_deploy_outputs() {
    let short = FlowKey::from_signing_key(b"shared-signing-key").secrets("state-1");
    assert_eq!(short.nonce, "ZEXXGuYYocLh_YlLBg54XCdxHsKRSgADGtpj61appXg");
    assert_eq!(
        short.idp_verifier,
        "vWp4lAMx0RYmTJ6WnuayJalHlJr949eIVrQZJQ59JPc"
    );
    let long = FlowKey::from_signing_key(&[b'a'; 100]).secrets("state-1");
    assert_eq!(long.nonce, "I_W9AHsNBCO94hDNbvO29Qi3EzbYykChK1PrO8z5RxU");
    assert_eq!(
        long.idp_verifier,
        "3sHGHbaq07z-D0waOzKbEJ_npILFB08b-LaZTeCRBwg"
    );
}

#[test]
fn replicas_sharing_a_signing_key_derive_the_same_secrets() {
    let signing_key = Uuid::new_v4().into_bytes();
    let a = FlowKey::from_signing_key(&signing_key).secrets("state-1");
    let b = FlowKey::from_signing_key(&signing_key).secrets("state-1");
    assert_eq!(a.nonce, b.nonce);
    assert_eq!(a.idp_verifier, b.idp_verifier);
    assert_eq!(a.idp_challenge(), b.idp_challenge());
}

#[test]
fn secrets_differ_by_state_key_and_purpose() {
    let signing_key = Uuid::new_v4().into_bytes();
    let other_key = Uuid::new_v4().into_bytes();
    let key = FlowKey::from_signing_key(&signing_key);
    let one = key.secrets("state-1");
    assert_ne!(one.nonce, one.idp_verifier);
    assert_ne!(one.idp_verifier, key.secrets("state-2").idp_verifier);
    let other = FlowKey::from_signing_key(&other_key).secrets("state-1");
    assert_ne!(one.idp_verifier, other.idp_verifier);
    assert_ne!(
        one.idp_verifier,
        FlowKey::random().secrets("state-1").idp_verifier
    );
}

#[test]
fn verifier_is_a_valid_rfc_7636_verifier() {
    let verifier = FlowKey::random().secrets("s").idp_verifier;
    assert_eq!(verifier.len(), 43);
    assert!(
        verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );
}
