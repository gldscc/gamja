#![forbid(unsafe_code)]
//! Zeroized webhook secret wrapper and HMAC-SHA256 signing/verification (`X-Gamja-Signature-256`).

use contracts::events::mask_secret;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroize;

/// Canonical HTTP header carrying the Gamja HMAC-SHA256 signature.
pub const GAMJA_SIGNATURE_HEADER: &str = "X-Gamja-Signature-256";

type HmacSha256 = Hmac<Sha256>;

/// Secret key material wrapped with `zeroize::Zeroize` on drop and redacted in `Debug`/`Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct HookSecret(String);

impl HookSecret {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn masked(&self) -> String {
        mask_secret(&self.0)
    }
}

impl Zeroize for HookSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for HookSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for HookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for HookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Compute `sha256=<64-char hex>` HMAC-SHA256 signature for `payload` using `secret`.
pub fn sign_hmac_sha256(secret: &[u8], payload: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        // HMAC-SHA256 accepts keys of any length; unreachable for Hmac<Sha256>.
        return String::new();
    };
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", model::hex::encode(&digest))
}

/// Constant-time verification of a `sha256=<64-char hex>` header value.
pub fn verify_hmac_sha256(secret: &[u8], payload: &[u8], signature_header: &str) -> bool {
    let Some(hex_part) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    if hex_part.len() != 64 {
        return false;
    }
    let Ok(expected) = model::hex::decode_array_exact::<32>(hex_part, "invalid signature hex")
    else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&expected).is_ok()
}
