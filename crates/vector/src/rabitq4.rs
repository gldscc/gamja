//! Extended 4-bit RaBitQ quantizer with deterministic FWHT orthogonal rotation.

#![forbid(unsafe_code)]

use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, Result,
    fastscan::QueryLut4,
    fwht::FwhtRotator,
    quantizer::{PreparedQuery, read_f32_le, validate_decode_args, validate_encode_args},
    simd,
};

/// 4-bit Extended RaBitQ quantizer using deterministic FWHT rotation and unbiased affine scaling.
///
/// Code layout (`padded_dim / 2` bytes): 2x 4-bit codes (`0..=15`) per byte, low nibble for even
/// rotated dimensions and high nibble for odd rotated dimensions.
///
/// Metadata layout (16 bytes): `[res_norm_sq: f32, vec_norm_sq: f32, scale: f32, offset: f32]`.
#[derive(Debug, Clone)]
pub struct RaBitQ4Quantizer {
    dim: usize,
    rotator: FwhtRotator,
}

impl RaBitQ4Quantizer {
    /// Constructs an Extended 4-bit RaBitQ quantizer for vectors of dimension `dim`.
    pub fn new(dim: usize) -> Self {
        Self::with_seed(dim, FwhtRotator::default_seed())
    }

    /// Constructs an Extended 4-bit RaBitQ quantizer with an explicit FWHT rotation seed.
    pub fn with_seed(dim: usize, rotation_seed: u64) -> Self {
        Self {
            dim,
            rotator: FwhtRotator::new(dim, rotation_seed),
        }
    }

    /// Returns the rotated/padded dimensionality (`>= 4`, power of two).
    #[inline]
    pub fn padded_dim(&self) -> usize {
        self.rotator.padded_dim()
    }

    /// Encodes `target` (or residual) into `code_out` and `meta_out` while preserving `vec_norm_sq`,
    /// reusing caller-supplied `rotated_scratch` to avoid heap allocations in tight loops.
    pub(crate) fn encode_with_scratch(
        &self,
        target: &[f32],
        vec_norm_sq: f32,
        code_out: &mut [u8],
        meta_out: &mut [u8],
        rotated_scratch: &mut Vec<f32>,
    ) -> Result<()> {
        validate_encode_args(
            self.dim,
            self.code_bytes(),
            self.meta_bytes(),
            target,
            code_out,
            meta_out,
        )?;
        let padded_dim = self.rotator.padded_dim();
        rotated_scratch.resize(padded_dim, 0.0);
        self.rotator.rotate_into(target, rotated_scratch)?;

        let res_norm_sq = simd::dot_f32(target, target);
        if res_norm_sq <= 0.0 || !res_norm_sq.is_finite() {
            code_out.fill(0);
            write_meta(meta_out, 0.0, vec_norm_sq, 0.0, 0.0);
            return Ok(());
        }

        let res_norm = res_norm_sq.sqrt();
        let inv_norm = 1.0 / res_norm;

        let mut u_min = f32::INFINITY;
        let mut u_max = f32::NEG_INFINITY;
        for &r in rotated_scratch.iter() {
            let u = r * inv_norm;
            u_min = u_min.min(u);
            u_max = u_max.max(u);
        }

        let span = u_max - u_min;
        let delta = if span > 0.0 && span.is_finite() {
            span / 15.0
        } else {
            0.0
        };
        let inv_delta = if delta > 0.0 { 1.0 / delta } else { 0.0 };

        // Quantize rotated unit vector coordinates onto `0..=15` and solve exact OLS affine fit
        // `(a, b)` in unit space (`u_hat = a + b * k`, giving optimal unbiased projection).
        let mut sum_k = 0.0f64;
        let mut sum_kk = 0.0f64;
        let mut sum_u = 0.0f64;
        let mut sum_uk = 0.0f64;

        for (pair_idx, dst) in code_out.iter_mut().enumerate() {
            let u0 = rotated_scratch[2 * pair_idx] * inv_norm;
            let u1 = rotated_scratch[2 * pair_idx + 1] * inv_norm;

            let k0 = if inv_delta > 0.0 {
                ((u0 - u_min) * inv_delta).round().clamp(0.0, 15.0) as u8
            } else {
                0
            };
            let k1 = if inv_delta > 0.0 {
                ((u1 - u_min) * inv_delta).round().clamp(0.0, 15.0) as u8
            } else {
                0
            };
            *dst = k0 | (k1 << 4);

            let fk0 = k0 as f64;
            let fk1 = k1 as f64;
            let fu0 = u0 as f64;
            let fu1 = u1 as f64;
            sum_k += fk0 + fk1;
            sum_kk += fk0 * fk0 + fk1 * fk1;
            sum_u += fu0 + fu1;
            sum_uk += fu0 * fk0 + fu1 * fk1;
        }

        let n = padded_dim as f64;
        let denom = n * sum_kk - sum_k * sum_k;
        let (unit_scale, unit_offset) = if denom > 1e-12 {
            let b = (n * sum_uk - sum_u * sum_k) / denom;
            let a = (sum_u - b * sum_k) / n;
            (b, a)
        } else {
            (0.0, sum_u / n)
        };

        let scale = (res_norm as f64 * unit_scale) as f32;
        let offset = (res_norm as f64 * unit_offset) as f32;
        write_meta(meta_out, res_norm_sq, vec_norm_sq, scale, offset);
        Ok(())
    }

    /// Estimates `dot(query, x)` directly from a prepared rotated query and nibble-packed code.
    pub(crate) fn estimate_dot_prepared(
        &self,
        prepared: &PreparedQuery,
        code: &[u8],
        meta: &[u8],
    ) -> (f32, f32, f32) {
        let res_norm_sq = read_f32_le(meta, 0);
        let vec_norm_sq = read_f32_le(meta, 4);
        let scale = read_f32_le(meta, 8);
        let offset = read_f32_le(meta, 12);

        let mut sum_qk = 0.0f32;
        for (pair_idx, &byte) in code.iter().enumerate() {
            let q0 = prepared.floats[2 * pair_idx];
            let q1 = prepared.floats[2 * pair_idx + 1];
            let k0 = (byte & 0x0F) as f32;
            let k1 = (byte >> 4) as f32;
            sum_qk += q0 * k0 + q1 * k1;
        }
        let est_dot = offset * prepared.rabitq4_lut.sum_q() + scale * sum_qk;
        (est_dot, res_norm_sq, vec_norm_sq)
    }
}

#[inline]
fn write_meta(meta_out: &mut [u8], res_norm_sq: f32, vec_norm_sq: f32, scale: f32, offset: f32) {
    meta_out[0..4].copy_from_slice(&res_norm_sq.to_le_bytes());
    meta_out[4..8].copy_from_slice(&vec_norm_sq.to_le_bytes());
    meta_out[8..12].copy_from_slice(&scale.to_le_bytes());
    meta_out[12..16].copy_from_slice(&offset.to_le_bytes());
}

impl Quantizer for RaBitQ4Quantizer {
    fn kind(&self) -> QuantizerKind {
        QuantizerKind::RaBitQ4
    }

    fn dim(&self) -> usize {
        self.dim
    }

    fn code_bytes(&self) -> usize {
        self.rotator.padded_dim() / 2
    }

    fn meta_bytes(&self) -> usize {
        16
    }

    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()> {
        let norm_sq = simd::dot_f32(vec, vec);
        let mut scratch = Vec::with_capacity(self.rotator.padded_dim());
        self.encode_with_scratch(vec, norm_sq, code_out, meta_out, &mut scratch)
    }

    fn encode_with_vec_norm(
        &self,
        target: &[f32],
        vec_norm_sq: f32,
        code_out: &mut [u8],
        meta_out: &mut [u8],
    ) -> Result<()> {
        let mut scratch = Vec::with_capacity(self.rotator.padded_dim());
        self.encode_with_scratch(target, vec_norm_sq, code_out, meta_out, &mut scratch)
    }

    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()> {
        validate_decode_args(
            self.dim,
            self.code_bytes(),
            self.meta_bytes(),
            code,
            meta,
            out,
        )?;
        let scale = read_f32_le(meta, 8);
        let offset = read_f32_le(meta, 12);
        let padded_dim = self.rotator.padded_dim();
        let mut rotated = vec![0.0f32; padded_dim];
        for (pair_idx, &byte) in code.iter().enumerate() {
            rotated[2 * pair_idx] = offset + scale * ((byte & 0x0F) as f32);
            rotated[2 * pair_idx + 1] = offset + scale * ((byte >> 4) as f32);
        }
        self.rotator.inverse_rotate_into(&rotated, out)
    }

    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()> {
        if query.len() != self.dim {
            return Err(Error::InvalidArgument("query dimension mismatch"));
        }
        let padded_dim = self.rotator.padded_dim();
        out.kind = Some(QuantizerKind::RaBitQ4);
        out.dim = self.dim;
        out.norm_sq = simd::dot_f32(query, query);
        out.floats.resize(padded_dim, 0.0);
        self.rotator.rotate_into(query, &mut out.floats)?;
        QueryLut4::build_into(&out.floats, &mut out.rabitq4_lut)?;
        Ok(())
    }

    fn score_prepared(
        &self,
        prepared: &PreparedQuery,
        metric: DistanceMetric,
        code: &[u8],
        meta: &[u8],
        _scratch_f32: &mut Vec<f32>,
    ) -> f32 {
        let (est_dot, res_norm_sq, vec_norm_sq) = self.estimate_dot_prepared(prepared, code, meta);
        match metric {
            DistanceMetric::Dot => -est_dot,
            DistanceMetric::L2 => (prepared.norm_sq + res_norm_sq - 2.0 * est_dot).max(0.0),
            DistanceMetric::Cosine => {
                simd::finish_cosine_distance(est_dot, prepared.norm_sq, vec_norm_sq)
            }
        }
    }
}
