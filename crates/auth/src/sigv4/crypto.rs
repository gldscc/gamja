use super::{SigV4Error, SigV4ErrorKind};
use sha2::{Digest, Sha256};

pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    crate::hmac_sha256_parts(key, &[msg])
}

pub(super) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let expected = hmac_sha256(b"gamja-sigv4-digest-eq", b);
    let actual = hmac_sha256(b"gamja-sigv4-digest-eq", a);
    crate::saml::xml::constant_time_eq(&actual, &expected)
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode_lower(&Sha256::digest(bytes))
}

/// Pure-Rust lowercase hex encoder.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character hex string into `[u8; 32]`.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], SigV4Error> {
    if hex.len() != 64 {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "expected 64-character hex digest",
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            SigV4Error::new(SigV4ErrorKind::MalformedAuthorization, "invalid hex digit")
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            SigV4Error::new(SigV4ErrorKind::MalformedAuthorization, "invalid hex digit")
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(super) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
