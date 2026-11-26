//! Transposed 4-bit FastScan32 block layout and quantized query lookup tables.

#![forbid(unsafe_code)]

use crate::{Error, Result, simd};

/// Number of vectors packed into a single transposed FastScan block.
pub const FASTSCAN_BLOCK_LANES: usize = 32;

/// Transposed 4-bit code block storing up to 32 vectors across `padded_dim` dimensions.
///
/// For each dimension pair `p in 0..(padded_dim / 2)`, stores 32 bytes where byte `v`
/// (`0..32`) packs vector `v`'s even dimension `2p` in the low nibble (`0..15`) and
/// odd dimension `2p + 1` in the high nibble (`0..15`).
#[derive(Debug, Clone)]
pub struct FastScanBlock32 {
    padded_dim: usize,
    data: Vec<u8>,
}

impl FastScanBlock32 {
    /// Returns the byte length of one [`FastScanBlock32`] for `padded_dim` dimensions.
    #[inline]
    pub const fn block_bytes(padded_dim: usize) -> usize {
        (padded_dim / 2) * FASTSCAN_BLOCK_LANES
    }

    /// Creates a zero-initialized [`FastScanBlock32`] for `padded_dim` (even, `>= 2`).
    pub fn new(padded_dim: usize) -> Result<Self> {
        if padded_dim < 2 || !padded_dim.is_multiple_of(2) {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 requires even padded_dim >= 2",
            ));
        }
        Ok(Self {
            padded_dim,
            data: vec![0u8; Self::block_bytes(padded_dim)],
        })
    }

    /// Returns the padded dimension count for this block.
    #[inline]
    pub fn padded_dim(&self) -> usize {
        self.padded_dim
    }

    /// Zeros all packed code bytes in this block.
    pub fn clear(&mut self) {
        self.data.fill(0);
    }

    /// Returns the packed transposed byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the mutable packed transposed byte slice.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Packs a single vector's nibble-packed 4-bit code (`len == padded_dim / 2`) into `lane`.
    pub fn pack_vector(&mut self, lane: usize, per_vec_code: &[u8]) -> Result<()> {
        pack_vector_into_block(&mut self.data, self.padded_dim, lane, per_vec_code)
    }

    /// Packs `count <= 32` contiguous per-vector codes into `dst_block`, zeroing unused lanes.
    pub fn pack_from_codes(
        codes_flat: &[u8],
        count: usize,
        padded_dim: usize,
        dst_block: &mut [u8],
    ) -> Result<()> {
        if padded_dim < 2 || !padded_dim.is_multiple_of(2) {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 requires even padded_dim >= 2",
            ));
        }
        if count > FASTSCAN_BLOCK_LANES {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 count exceeds 32 lanes",
            ));
        }
        let code_bytes = padded_dim / 2;
        if codes_flat.len() != count * code_bytes {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 source codes length mismatch",
            ));
        }
        if dst_block.len() != Self::block_bytes(padded_dim) {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 destination buffer length mismatch",
            ));
        }
        dst_block.fill(0);
        for lane in 0..count {
            let src = &codes_flat[lane * code_bytes..(lane + 1) * code_bytes];
            for (pair, &byte) in src.iter().enumerate() {
                dst_block[pair * FASTSCAN_BLOCK_LANES + lane] = byte;
            }
        }
        Ok(())
    }

    /// Accumulates quantized 4-bit LUT dot sums across all 32 vector lanes into `out_u32`.
    #[inline]
    pub fn accumulate(&self, query_lut: &QueryLut4, out_u32: &mut [u32; FASTSCAN_BLOCK_LANES]) {
        simd::fastscan32_accumulate(&self.data, query_lut.luts(), out_u32);
    }
}

/// Packs one per-vector code (`len == padded_dim / 2`) into `lane` of a raw `FastScanBlock32` buffer.
pub(crate) fn pack_vector_into_block(
    dst_block: &mut [u8],
    padded_dim: usize,
    lane: usize,
    per_vec_code: &[u8],
) -> Result<()> {
    if lane >= FASTSCAN_BLOCK_LANES {
        return Err(Error::InvalidArgument("FastScanBlock32 lane out of bounds"));
    }
    let code_bytes = padded_dim / 2;
    if per_vec_code.len() != code_bytes
        || dst_block.len() != FastScanBlock32::block_bytes(padded_dim)
    {
        return Err(Error::InvalidArgument(
            "FastScanBlock32 pack buffer length mismatch",
        ));
    }
    for (pair, &byte) in per_vec_code.iter().enumerate() {
        dst_block[pair * FASTSCAN_BLOCK_LANES + lane] = byte;
    }
    Ok(())
}

/// Per-dimension 16-entry `u8` lookup tables for FastScan32 4-bit asymmetric dot estimation.
///
/// For each dimension `d`, shifts `q_rot[d] * k` by `min(0, 15 * q_rot[d])` so every entry
/// is non-negative in `[0, 15 * max_d |q_rot[d]|]`, maximizing 8-bit `0..=255` LUT precision.
#[derive(Debug, Clone, Default)]
pub struct QueryLut4 {
    padded_dim: usize,
    luts: Vec<[u8; 16]>,
    sum_q: f32,
    lut_bias: f32,
    lut_scale: f32,
}

impl QueryLut4 {
    /// Builds a [`QueryLut4`] from a rotated query slice (`len` even).
    pub fn from_rotated_query(rotated_query: &[f32]) -> Result<Self> {
        let mut lut = Self::default();
        Self::build_into(rotated_query, &mut lut)?;
        Ok(lut)
    }

    /// Rebuilds `out` from `rotated_query` in place, reusing existing heap capacity.
    pub fn build_into(rotated_query: &[f32], out: &mut Self) -> Result<()> {
        if rotated_query.len() < 2 || !rotated_query.len().is_multiple_of(2) {
            return Err(Error::InvalidArgument(
                "QueryLut4 requires even rotated_query length >= 2",
            ));
        }
        out.padded_dim = rotated_query.len();
        out.luts.resize(rotated_query.len(), [0u8; 16]);

        let mut sum_q = 0.0f64;
        let mut max_abs = 0.0f32;
        for &q in rotated_query {
            sum_q += q as f64;
            max_abs = max_abs.max(q.abs());
        }
        out.sum_q = sum_q as f32;

        if max_abs == 0.0 || !max_abs.is_finite() {
            for table in &mut out.luts {
                table.fill(0);
            }
            out.lut_bias = 0.0;
            out.lut_scale = 0.0;
            return Ok(());
        }

        let lut_scale = (15.0 * max_abs) / 255.0;
        let inv_scale = 1.0 / lut_scale;
        let mut lut_bias = 0.0f64;

        for (&q, table) in rotated_query.iter().zip(out.luts.iter_mut()) {
            let dim_min = if q < 0.0 { 15.0 * q } else { 0.0 };
            lut_bias += dim_min as f64;
            for (k, slot) in table.iter_mut().enumerate() {
                let shifted = q * (k as f32) - dim_min;
                *slot = (shifted * inv_scale).round().clamp(0.0, 255.0) as u8;
            }
        }
        out.lut_bias = lut_bias as f32;
        out.lut_scale = lut_scale;
        Ok(())
    }

    /// Returns the `[u8; 16]` lookup tables indexed by dimension `0..padded_dim`.
    #[inline]
    pub fn luts(&self) -> &[[u8; 16]] {
        &self.luts
    }

    /// Sum of rotated query coordinates `sum_d q_rot[d]`.
    #[inline]
    pub fn sum_q(&self) -> f32 {
        self.sum_q
    }

    /// Heap capacity held by this lookup table in bytes.
    #[inline]
    pub fn capacity_bytes(&self) -> usize {
        self.luts.capacity() * std::mem::size_of::<[u8; 16]>()
    }

    /// Reconstructs estimated `<q_rot, r_hat>` from an accumulated `u32` LUT sum and vector `(scale, offset)`.
    #[inline]
    pub fn estimate_dot(&self, acc_u32: u32, scale: f32, offset: f32) -> f32 {
        let sum_qk = self.lut_bias + self.lut_scale * (acc_u32 as f32);
        offset * self.sum_q + scale * sum_qk
    }
}
