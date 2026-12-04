//! Deterministic Fast Walsh-Hadamard Transform (`FWHT`) orthogonal rotator.
//!
//! Applies a seeded diagonal Rademacher sign flip (`+1` / `-1` derived via
//! BLAKE3 XOF) followed by the normalized Sylvester-Hadamard butterfly
//! (`O(D_pad log D_pad)`), preserving L2 norms and inner products while
//! spreading energy across coordinates before 4-bit RaBitQ quantization.

#![forbid(unsafe_code)]

use model::{Error, Result};

/// Orthogonal random-sign Fast Walsh-Hadamard Transform rotator.
#[derive(Debug, Clone)]
pub struct FwhtRotator {
    dim: usize,
    padded_dim: usize,
    signs: Vec<f32>,
}

impl FwhtRotator {
    /// Default deterministic rotation seed (`"GJRQ4\0\0\x01"`).
    pub const fn default_seed() -> u64 {
        0x474A_5242_5134_0001
    }

    /// Constructs a deterministic FWHT rotator for vectors of length `dim`.
    pub fn new(dim: usize, seed: u64) -> Self {
        let padded_dim = dim.max(1).next_power_of_two().max(4);
        let signs = derive_signs(padded_dim, seed);
        Self {
            dim,
            padded_dim,
            signs,
        }
    }

    /// Logical input vector dimensionality.
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Power-of-two padded dimensionality (`>= 4`) used by FWHT butterflies.
    pub fn padded_dim(&self) -> usize {
        self.padded_dim
    }

    /// Rotates `input` (`len == dim`) into `out_padded` (`len == padded_dim`).
    pub fn rotate_into(&self, input: &[f32], out_padded: &mut [f32]) -> Result<()> {
        if input.len() != self.dim {
            return Err(Error::InvalidArgument(
                "input vector dimension mismatch".into(),
            ));
        }
        if out_padded.len() != self.padded_dim {
            return Err(Error::InvalidArgument(
                "output padded buffer length mismatch".into(),
            ));
        }
        for (dst, (&src, &sign)) in out_padded[..self.dim]
            .iter_mut()
            .zip(input.iter().zip(self.signs[..self.dim].iter()))
        {
            *dst = src * sign;
        }
        out_padded[self.dim..].fill(0.0);
        fwht_in_place(out_padded);
        Ok(())
    }

    /// Allocates and returns the rotated vector of length `padded_dim`.
    pub fn rotate(&self, input: &[f32]) -> Result<Vec<f32>> {
        if input.len() != self.dim {
            return Err(Error::InvalidArgument(
                "input vector dimension mismatch".into(),
            ));
        }
        let mut out = vec![0.0f32; self.padded_dim];
        self.rotate_into(input, &mut out)?;
        Ok(out)
    }

    /// Applies the exact orthogonal inverse transform from `rotated_padded` into `out`.
    pub fn inverse_rotate_into(&self, rotated_padded: &[f32], out: &mut [f32]) -> Result<()> {
        if rotated_padded.len() != self.padded_dim {
            return Err(Error::InvalidArgument(
                "rotated padded vector length mismatch".into(),
            ));
        }
        if out.len() != self.dim {
            return Err(Error::InvalidArgument(
                "output vector dimension mismatch".into(),
            ));
        }
        let mut scratch = rotated_padded.to_vec();
        fwht_in_place(&mut scratch);
        for (dst, (&val, &sign)) in out.iter_mut().zip(
            scratch[..self.dim]
                .iter()
                .zip(self.signs[..self.dim].iter()),
        ) {
            *dst = val * sign;
        }
        Ok(())
    }
}

fn derive_signs(padded_dim: usize, seed: u64) -> Vec<f32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja.fwht.signs");
    hasher.update(&seed.to_le_bytes());
    let mut xof = hasher.finalize_xof();
    let mut buf = [0u8; 64];
    let mut signs = Vec::with_capacity(padded_dim);
    while signs.len() < padded_dim {
        xof.fill(&mut buf);
        for &byte in &buf {
            for bit in 0..8 {
                if signs.len() == padded_dim {
                    break;
                }
                let sign = if (byte >> bit) & 1 == 0 {
                    1.0f32
                } else {
                    -1.0f32
                };
                signs.push(sign);
            }
            if signs.len() == padded_dim {
                break;
            }
        }
    }
    signs
}

fn fwht_in_place(buf: &mut [f32]) {
    let n = buf.len();
    debug_assert!(n.is_power_of_two());
    let mut h = 1usize;
    while h < n {
        for chunk in buf.chunks_exact_mut(h << 1) {
            let (lo, hi) = chunk.split_at_mut(h);
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                let a = *u;
                let b = *v;
                *u = a + b;
                *v = a - b;
            }
        }
        h <<= 1;
    }
    let scale = 1.0f32 / (n as f32).sqrt();
    for x in buf.iter_mut() {
        *x *= scale;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestRng;

    #[test]
    fn fwht_padded_dim_validation_and_orthogonality_hold_across_dims() {
        assert_eq!(FwhtRotator::default_seed(), 0x474A_5242_5134_0001);
        for (d, pad) in [
            (0, 4),
            (1, 4),
            (3, 4),
            (4, 4),
            (5, 8),
            (384, 512),
            (768, 1024),
            (1536, 2048),
            (3072, 4096),
        ] {
            assert_eq!(FwhtRotator::new(d, 1).padded_dim(), pad);
        }
        let rot = FwhtRotator::new(5, FwhtRotator::default_seed());
        let (mut op, mut out) = (vec![0.0; 8], vec![0.0; 5]);
        assert!(rot.rotate_into(&[1.0; 4], &mut op).is_err());
        assert!(rot.rotate_into(&[1.0; 5], &mut op[..7]).is_err());
        assert!(rot.rotate(&[1.0; 6]).is_err());
        assert!(rot.inverse_rotate_into(&[0.0; 7], &mut out).is_err());
        assert!(rot.inverse_rotate_into(&[0.0; 8], &mut out[..4]).is_err());

        let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>();
        for dim in [32usize, 64, 128, 384, 768, 1536, 3072] {
            let ra = FwhtRotator::new(dim, FwhtRotator::default_seed());
            let rb = FwhtRotator::new(dim, FwhtRotator::default_seed());
            let ro = FwhtRotator::new(dim, FwhtRotator::default_seed() ^ 0xFF);
            let mut rng = TestRng::new(100 + dim as u64);
            let (x, y) = (rng.next_unit_vec(dim), rng.next_unit_vec(dim));
            let (rxa, rxb, rya) = (
                ra.rotate(&x).unwrap(),
                rb.rotate(&x).unwrap(),
                ra.rotate(&y).unwrap(),
            );
            assert!(rxa == rxb && rxa != ro.rotate(&x).unwrap());
            assert!((dot(&x, &x).sqrt() - dot(&rxa, &rxa).sqrt()).abs() < 1e-4);
            assert!((dot(&x, &y) - dot(&rxa, &rya)).abs() < 1e-4);
            let mut rec = vec![0.0f32; dim];
            ra.inverse_rotate_into(&rxa, &mut rec).unwrap();
            assert!(x.iter().zip(&rec).all(|(a, b)| (a - b).abs() < 1e-4));
        }
    }
}
