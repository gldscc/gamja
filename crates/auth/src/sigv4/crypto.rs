use super::{SigV4Error, SigV4ErrorKind};

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    model::hex::encode(&model::crypto::sha256(bytes))
}

/// Decode a 64-character hex string into `[u8; 32]`.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], SigV4Error> {
    model::hex::decode_array_exact::<32>(hex, "expected 64-character hex digest").map_err(|_| {
        SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "expected 64-character hex digest",
        )
    })
}
