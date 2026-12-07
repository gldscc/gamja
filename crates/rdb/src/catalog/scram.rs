//! Pure-Rust SCRAM-SHA-256 password verifier generator (RFC 5802 / PostgreSQL format).

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::rdb::{RdbError, RdbResult};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Default PBKDF2-HMAC-SHA256 iteration count matching PostgreSQL 16+.
pub const SCRAM_ITERATIONS: u32 = 4096;

/// Generate a PostgreSQL-compatible `SCRAM-SHA-256$<iters>:<salt_b64>$<StoredKey_b64>:<ServerKey_b64>` verifier.
pub fn hash_scram_sha256(password: &str) -> RdbResult<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| RdbError::internal("failed to generate SCRAM salt"))?;
    Ok(hash_scram_sha256_with_salt(
        password,
        &salt,
        SCRAM_ITERATIONS,
    ))
}

/// Deterministic SCRAM-SHA-256 verifier derivation given explicit salt & iteration count.
pub fn hash_scram_sha256_with_salt(password: &str, salt: &[u8], iterations: u32) -> String {
    let salted = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations.max(1));
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key: [u8; 32] = Sha256::digest(client_key).into();
    let server_key = hmac_sha256(&salted, b"Server Key");
    format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        B64.encode(salt),
        B64.encode(stored_key),
        B64.encode(server_key)
    )
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts keys of any size"),
    };
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &msg);
    let mut out = u;
    for _ in 1..iterations {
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
    fn scram_sha256_verifier_format_is_valid_postgres_string() {
        let v = hash_scram_sha256_with_salt("secret123", b"0123456789abcdef", 4096);
        assert!(v.starts_with("SCRAM-SHA-256$4096:"));
        let rest = v.strip_prefix("SCRAM-SHA-256$4096:").unwrap();
        let (salt_b64, keys) = rest.split_once('$').unwrap();
        let (stored_b64, server_b64) = keys.split_once(':').unwrap();
        assert_eq!(B64.decode(salt_b64).unwrap(), b"0123456789abcdef");
        assert_eq!(B64.decode(stored_b64).unwrap().len(), 32);
        assert_eq!(B64.decode(server_b64).unwrap().len(), 32);
    }
}
