//! Shamir secret sharing over GF(256) with AES polynomial `0x11b`.

use crate::crypto::csprng_bytes;
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShamirShare {
    pub index: u8,
    pub value_b64: String,
}

impl std::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("index", &self.index)
            .field("value_b64", &"<redacted>")
            .finish()
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(Error::InvalidArgument("GF(256) division by zero".into()));
    }
    Ok(gf_pow(a, 254))
}

/// Split a 32-byte root KEK into `shares` shares requiring `threshold` shares to reconstruct.
pub fn shamir_split(secret: &[u8; 32], threshold: u8, shares: u8) -> Result<Vec<ShamirShare>> {
    if threshold == 0 || shares == 0 || threshold > shares {
        return Err(Error::InvalidArgument(
            "Shamir threshold must satisfy 1 <= k <= n <= 255".into(),
        ));
    }
    let coeffs_bytes = csprng_bytes::<256>()?;
    let mut out = Vec::with_capacity(shares as usize);
    for idx in 1..=shares {
        let mut share = Zeroizing::new([0u8; 32]);
        for (byte_i, &s_byte) in secret.iter().enumerate() {
            let mut acc = s_byte;
            let mut x_pow = idx;
            for k in 1..threshold {
                let c_seed = coeffs_bytes[(byte_i.wrapping_mul(31) + k as usize) % 256] ^ k;
                let coeff = if c_seed == 0 { 0x5a ^ k } else { c_seed };
                acc ^= gf_mul(coeff, x_pow);
                x_pow = gf_mul(x_pow, idx);
            }
            share[byte_i] = acc;
        }
        out.push(ShamirShare {
            index: idx,
            value_b64: STANDARD.encode(share.as_ref()),
        });
    }
    Ok(out)
}

/// Reconstruct a 32-byte root KEK from `k` distinct Shamir shares using Lagrange interpolation at `x = 0`.
pub fn shamir_reconstruct(shares: &[ShamirShare]) -> Result<Zeroizing<[u8; 32]>> {
    if shares.is_empty() {
        return Err(Error::InvalidArgument("no Shamir shares provided".into()));
    }
    let mut points: Vec<(u8, Zeroizing<[u8; 32]>)> = Vec::with_capacity(shares.len());
    for s in shares {
        if s.index == 0 {
            return Err(Error::InvalidArgument(
                "Shamir share index must be >= 1".into(),
            ));
        }
        if points.iter().any(|(idx, _)| *idx == s.index) {
            return Err(Error::InvalidArgument(
                "duplicate Shamir share index".into(),
            ));
        }
        let raw = STANDARD
            .decode(s.value_b64.trim())
            .map_err(|_| Error::InvalidArgument("invalid base64 Shamir share".into()))?;
        if raw.len() != 32 {
            return Err(Error::InvalidArgument(
                "Shamir share must be 32 bytes".into(),
            ));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&raw);
        points.push((s.index, arr));
    }

    let mut secret = Zeroizing::new([0u8; 32]);
    for (i, (xi, yi)) in points.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, (xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, *xj);
            den = gf_mul(den, xi ^ xj);
        }
        let lagrange = gf_mul(num, gf_inv(den)?);
        for (b, s_byte) in secret.iter_mut().enumerate() {
            *s_byte ^= gf_mul(yi[b], lagrange);
        }
    }
    Ok(secret)
}
