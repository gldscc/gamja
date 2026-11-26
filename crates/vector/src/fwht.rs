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
            return Err(Error::InvalidArgument("input vector dimension mismatch"));
        }
        if out_padded.len() != self.padded_dim {
            return Err(Error::InvalidArgument(
                "output padded buffer length mismatch",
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
            return Err(Error::InvalidArgument("input vector dimension mismatch"));
        }
        let mut out = vec![0.0f32; self.padded_dim];
        self.rotate_into(input, &mut out)?;
        Ok(out)
    }

    /// Applies the exact orthogonal inverse transform from `rotated_padded` into `out`.
    pub fn inverse_rotate_into(&self, rotated_padded: &[f32], out: &mut [f32]) -> Result<()> {
        if rotated_padded.len() != self.padded_dim {
            return Err(Error::InvalidArgument(
                "rotated padded vector length mismatch",
            ));
        }
        if out.len() != self.dim {
            return Err(Error::InvalidArgument("output vector dimension mismatch"));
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

    fn synthetic_vec(dim: usize, seed: u64) -> Vec<f32> {
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(dim);
        for _ in 0..dim {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let unit = (((s >> 32) as u32) as f32 / u32::MAX as f32) * 2.0 - 1.0;
            out.push(unit);
        }
        let norm = out.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
        for x in &mut out {
            *x /= norm;
        }
        out
    }

    fn dot(a: &[f32], b: &[f32]) -> f32 {
        a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
    }

    #[test]
    fn padded_dim_and_validation_work_across_edge_cases() {
        assert_eq!(FwhtRotator::default_seed(), 0x474A_5242_5134_0001);
        assert_eq!(FwhtRotator::new(0, 1).padded_dim(), 4);
        assert_eq!(FwhtRotator::new(1, 1).padded_dim(), 4);
        assert_eq!(FwhtRotator::new(3, 1).padded_dim(), 4);
        assert_eq!(FwhtRotator::new(4, 1).padded_dim(), 4);
        assert_eq!(FwhtRotator::new(5, 1).padded_dim(), 8);
        assert_eq!(FwhtRotator::new(384, 1).padded_dim(), 512);
        assert_eq!(FwhtRotator::new(768, 1).padded_dim(), 1024);
        assert_eq!(FwhtRotator::new(1536, 1).padded_dim(), 2048);
        assert_eq!(FwhtRotator::new(3072, 1).padded_dim(), 4096);

        let rot = FwhtRotator::new(5, FwhtRotator::default_seed());
        assert_eq!(rot.dim(), 5);
        assert_eq!(rot.padded_dim(), 8);

        let mut out_pad = vec![0.0; 8];
        assert!(rot.rotate_into(&[1.0; 4], &mut out_pad).is_err());
        assert!(rot.rotate_into(&[1.0; 5], &mut out_pad[..7]).is_err());
        assert!(rot.rotate(&[1.0; 6]).is_err());

        let mut out = vec![0.0; 5];
        assert!(rot.inverse_rotate_into(&[0.0; 7], &mut out).is_err());
        assert!(rot.inverse_rotate_into(&[0.0; 8], &mut out[..4]).is_err());
    }

    #[test]
    fn norm_inner_product_roundtrip_and_determinism_hold_across_dims() {
        for &dim in &[32usize, 64, 128, 384, 768, 1536, 3072] {
            let rot_a = FwhtRotator::new(dim, FwhtRotator::default_seed());
            let rot_b = FwhtRotator::new(dim, FwhtRotator::default_seed());
            let rot_other = FwhtRotator::new(dim, FwhtRotator::default_seed() ^ 0xFF);
            assert_eq!(rot_a.dim(), dim);
            assert!(rot_a.padded_dim().is_power_of_two());
            assert!(rot_a.padded_dim() >= 4 && rot_a.padded_dim() >= dim);

            let x = synthetic_vec(dim, 100 + dim as u64);
            let y = synthetic_vec(dim, 2000 + dim as u64);

            let rx_a = rot_a.rotate(&x).unwrap();
            let rx_b = rot_b.rotate(&x).unwrap();
            let ry_a = rot_a.rotate(&y).unwrap();
            let rx_other = rot_other.rotate(&x).unwrap();

            // Determinism across equal seeds and distinctness across different seeds.
            assert_eq!(rx_a, rx_b, "determinism failed for dim={dim}");
            assert_ne!(rx_a, rx_other, "seed variation failed for dim={dim}");

            // L2 norm preservation.
            let norm_x = dot(&x, &x).sqrt();
            let norm_rx = dot(&rx_a, &rx_a).sqrt();
            assert!(
                (norm_x - norm_rx).abs() < 1e-4,
                "norm mismatch dim={dim}: {norm_x} vs {norm_rx}"
            );

            // Inner-product invariance.
            let ip_orig = dot(&x, &y);
            let ip_rot = dot(&rx_a, &ry_a);
            assert!(
                (ip_orig - ip_rot).abs() < 1e-4,
                "inner product mismatch dim={dim}: {ip_orig} vs {ip_rot}"
            );

            // Exact inverse roundtrip.
            let mut recovered = vec![0.0f32; dim];
            rot_a.inverse_rotate_into(&rx_a, &mut recovered).unwrap();
            let max_err = x
                .iter()
                .zip(recovered.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                max_err < 1e-4,
                "roundtrip error too large for dim={dim}: max_err={max_err}"
            );
        }
    }
}
