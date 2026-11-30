//! Constant-time byte and digest comparison primitives.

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
}
