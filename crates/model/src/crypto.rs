//! Constant-time comparisons, SHA-256, HMAC-SHA256, and PBKDF2-HMAC-SHA256 primitives.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Compare two byte slices in constant time with respect to their contents.
///
/// Returns `false` immediately when lengths differ.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Compare two 32-byte digests or MACs in constant time.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Compare two UTF-8 strings in constant time with respect to their contents.
pub fn ct_str_eq(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

/// Compute SHA-256 digest of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compute HMAC-SHA256 over a sequence of message parts using `key`.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts keys of any size"),
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Compute HMAC-SHA256 over `msg` using `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[msg])
}

/// Compute single-block (32-byte) PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 5802 `Hi`).
///
/// Clamps `iterations` to at least `1`.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut u = hmac_sha256_parts(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for (acc, byte) in out.iter_mut().zip(u.iter()) {
            *acc ^= *byte;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_matches_equal_and_rejects_mismatches() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"secret-token", b"secret-token"));
        assert!(!ct_eq(b"secret-token", b"secret-tokeo"));
        assert!(!ct_eq(b"secret-token", b"tecret-token"));
        assert!(!ct_eq(b"secret", b"secret2"));
        assert!(ct_str_eq("bearer-123", "bearer-123"));
        assert!(!ct_str_eq("bearer-123", "bearer-124"));
    }

    #[test]
    fn ct_eq_32_checks_all_bytes() {
        let a = [0x5au8; 32];
        assert!(ct_eq_32(&a, &[0x5a; 32]));
        for idx in 0..32 {
            let mut b = a;
            b[idx] ^= 0x01;
            assert!(!ct_eq_32(&a, &b));
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector_and_parts() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            crate::hex::encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let mac_parts = hmac_sha256_parts(b"Jefe", &[b"what do ya ", b"want for ", b"nothing?"]);
        assert_eq!(mac, mac_parts);
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_standard_vectors() {
        // Standard PBKDF2-HMAC-SHA256 test vectors ("password", "salt", c=1, 2, 4096).
        assert_eq!(
            crate::hex::encode(&pbkdf2_hmac_sha256(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            crate::hex::encode(&pbkdf2_hmac_sha256(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            crate::hex::encode(&pbkdf2_hmac_sha256(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }
}
