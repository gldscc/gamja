use super::JOIN_TOKEN_PREFIX;
use constant_time_eq::constant_time_eq_32;
use model::{
    Error, Result,
    hex::{decode_array_lower, encode},
};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Parsed `GAMJA_JOIN_TOKEN` (`gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`).
#[derive(Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub token_id: [u8; 16],
    pub secret: [u8; 16],
    pub ca_sha256_pin: [u8; 32],
}

impl Drop for JoinToken {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinToken")
            .field("token_id", &encode(&self.token_id))
            .field("ca_sha256_pin", &encode(&self.ca_sha256_pin))
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl JoinToken {
    /// Generate a fresh CSPRNG join token bound to `ca_sha256_pin`.
    pub fn generate(ca_sha256_pin: [u8; 32]) -> Result<Self> {
        if ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument(
                "CA SHA-256 pin must be nonzero".into(),
            ));
        }
        let mut token_id = [0u8; 16];
        let mut secret = [0u8; 16];
        fill_nonzero_random(&mut token_id)?;
        fill_nonzero_random(&mut secret)?;
        Ok(Self {
            token_id,
            secret,
            ca_sha256_pin,
        })
    }

    /// Encode as `gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`.
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{JOIN_TOKEN_PREFIX}.{}.{}.{}",
            encode(&self.token_id),
            encode(&self.secret),
            encode(&self.ca_sha256_pin),
        ))
    }

    /// Strictly parse a `gjt1.<token_id>.<secret>.<ca_sha256_pin>` token string.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('.');
        let prefix = parts
            .next()
            .ok_or(Error::InvalidArgument("empty join token".into()))?;
        if prefix != JOIN_TOKEN_PREFIX {
            return Err(Error::InvalidArgument(
                "join token must begin with 'gjt1.'".into(),
            ));
        }
        let id_hex = parts
            .next()
            .ok_or(Error::InvalidArgument("join token missing token_id".into()))?;
        let secret_hex = parts
            .next()
            .ok_or(Error::InvalidArgument("join token missing secret".into()))?;
        let pin_hex = parts.next().ok_or(Error::InvalidArgument(
            "join token missing ca_sha256_pin".into(),
        ))?;
        if parts.next().is_some() {
            return Err(Error::InvalidArgument(
                "join token has unexpected trailing fields".into(),
            ));
        }
        let token_id =
            decode_array_lower::<16>(id_hex, "join token_id must be 32 lowercase hex digits")?;
        let secret =
            decode_array_lower::<16>(secret_hex, "join secret must be 32 lowercase hex digits")?;
        let ca_sha256_pin = decode_array_lower::<32>(
            pin_hex,
            "join ca_sha256_pin must be 64 lowercase hex digits",
        )?;
        if token_id == [0; 16] || secret == [0; 16] || ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument(
                "join token components must all be nonzero".into(),
            ));
        }
        Ok(Self {
            token_id,
            secret,
            ca_sha256_pin,
        })
    }

    /// Compute the domain-separated BLAKE3 hash of this token's secret.
    pub fn secret_hash(&self) -> [u8; 32] {
        hash_join_secret(&self.secret)
    }
}

/// Domain-separated BLAKE3 hash of a 16-byte join-token secret.
pub fn hash_join_secret(secret: &[u8; 16]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja-join-secret-v1");
    hasher.update(secret);
    *hasher.finalize().as_bytes()
}

/// Constant-time verification of a candidate join-token secret against its stored BLAKE3 hash.
pub fn verify_join_secret(expected_hash: &[u8; 32], candidate_secret: &[u8; 16]) -> bool {
    let candidate_hash = hash_join_secret(candidate_secret);
    constant_time_eq_32(expected_hash, &candidate_hash)
}

fn fill_nonzero_random<const N: usize>(buf: &mut [u8; N]) -> Result<()> {
    for _ in 0..8 {
        getrandom::fill(buf).map_err(|_| Error::backend_message("CSPRNG failed"))?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(());
        }
    }
    Err(Error::backend_message("CSPRNG produced all zeros"))
}
