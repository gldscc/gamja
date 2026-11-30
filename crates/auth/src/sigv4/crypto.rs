use super::{SigV4Error, SigV4ErrorKind};
use sha2::{Digest, Sha256};

pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    crate::hmac_sha256_parts(key, &[msg])
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    model::hex::encode(&Sha256::digest(bytes))
}

/// Decode a 64-character hex string into `[u8; 32]`.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], SigV4Error> {
    if hex.len() != 64 {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "expected 64-character hex digest",
        ));
    }
    model::hex::decode_array_exact::<32>(hex, "invalid hex digit")
        .map_err(|_| SigV4Error::new(SigV4ErrorKind::MalformedAuthorization, "invalid hex digit"))
}
