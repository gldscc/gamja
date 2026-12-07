/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    model::hex::encode(&model::crypto::sha256(bytes))
}
