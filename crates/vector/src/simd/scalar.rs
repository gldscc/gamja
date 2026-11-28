//! Portable safe scalar vector distance, scoring, and FastScan32 LUT kernels.

#![forbid(unsafe_code)]

use crate::{f16::f16_to_f32, fastscan::AlignedBlock32};

#[inline]
pub(crate) fn finish_cosine_distance(dot: f32, norm_a_sq: f32, norm_b_sq: f32) -> f32 {
    let denom = norm_a_sq.sqrt() * norm_b_sq.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        return 1.0;
    }
    let sim = (dot / denom).clamp(-1.0, 1.0);
    1.0 - sim
}

pub(crate) fn l2_squared_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut sum = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let d = x - y;
        sum += d * d;
    }
    sum
}

pub(crate) fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut sum = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        sum += x * y;
    }
    sum
}

pub(crate) fn cosine_distance_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() {
        return 1.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    finish_cosine_distance(dot, na, nb)
}

pub(crate) fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    let mut sum = 0i32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        sum += (x as i32) * (y as i32);
    }
    sum
}

pub(crate) fn dot_f16_scalar(a: &[u16], b: &[u16]) -> f32 {
    let mut sum = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        sum += f16_to_f32(x) * f16_to_f32(y);
    }
    sum
}

pub(crate) fn l2_squared_f16_scalar(a: &[u16], b: &[u16]) -> f32 {
    let mut sum = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let d = f16_to_f32(x) - f16_to_f32(y);
        sum += d * d;
    }
    sum
}

pub(crate) fn cosine_distance_f16_scalar(a: &[u16], b: &[u16]) -> f32 {
    if a.is_empty() {
        return 1.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let fx = f16_to_f32(x);
        let fy = f16_to_f32(y);
        dot += fx * fy;
        na += fx * fx;
        nb += fy * fy;
    }
    finish_cosine_distance(dot, na, nb)
}

pub(crate) fn hamming_binary_scalar(a: &[u8], b: &[u8]) -> u32 {
    let mut count = 0u32;
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    for (x, y) in a_chunks.iter().zip(b_chunks.iter()) {
        count += (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y)).count_ones();
    }
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        count += (x ^ y).count_ones();
    }
    count
}

#[inline]
fn fastscan32_lut_pair_into(
    chunk: &[u8; 32],
    lut_lo: &[u8; 16],
    lut_hi: &[u8; 16],
    out_u32: &mut [u32],
) {
    for (v, &b) in chunk.iter().enumerate() {
        let lo = (b & 0x0F) as usize;
        let hi = (b >> 4) as usize;
        out_u32[v] += (lut_lo[lo] as u32) + (lut_hi[hi] as u32);
    }
}

pub(crate) fn fastscan32_lut_scalar(
    packed_codes: &[u8],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan32_lut_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_codes.len(),
        num_pairs * 32,
        "fastscan32_lut_scalar packed_codes length mismatch"
    );
    out_u32.fill(0);
    let (chunks, _) = packed_codes.as_chunks::<32>();
    for (p, chunk) in chunks.iter().enumerate() {
        fastscan32_lut_pair_into(chunk, &luts[2 * p], &luts[2 * p + 1], out_u32);
    }
}

pub(crate) fn fastscan32_lut_blocks_scalar(
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan32_lut_blocks_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_lut_blocks_scalar packed_blocks length mismatch"
    );
    out_u32.fill(0);
    for (p, block) in packed_blocks.iter().enumerate() {
        fastscan32_lut_pair_into(&block.0, &luts[2 * p], &luts[2 * p + 1], out_u32);
    }
}

pub(crate) fn fastscan64_lut_scalar(
    packed_codes: &[u8],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 64],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan64_lut_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_codes.len(),
        num_pairs * 64,
        "fastscan64_lut_scalar packed_codes length mismatch"
    );
    out_u32.fill(0);
    let (chunks, _) = packed_codes.as_chunks::<32>();
    for p in 0..num_pairs {
        let lut_lo = &luts[2 * p];
        let lut_hi = &luts[2 * p + 1];
        fastscan32_lut_pair_into(&chunks[2 * p], lut_lo, lut_hi, &mut out_u32[..32]);
        fastscan32_lut_pair_into(&chunks[2 * p + 1], lut_lo, lut_hi, &mut out_u32[32..]);
    }
}

pub(crate) fn fastscan64_lut_blocks_scalar(
    blocks_lo: &[AlignedBlock32],
    blocks_hi: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 64],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan64_lut_blocks_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        blocks_lo.len(),
        num_pairs,
        "fastscan64_lut_blocks_scalar blocks_lo length mismatch"
    );
    assert_eq!(
        blocks_hi.len(),
        num_pairs,
        "fastscan64_lut_blocks_scalar blocks_hi length mismatch"
    );
    out_u32.fill(0);
    for p in 0..num_pairs {
        let lut_lo = &luts[2 * p];
        let lut_hi = &luts[2 * p + 1];
        fastscan32_lut_pair_into(&blocks_lo[p].0, lut_lo, lut_hi, &mut out_u32[..32]);
        fastscan32_lut_pair_into(&blocks_hi[p].0, lut_lo, lut_hi, &mut out_u32[32..]);
    }
}

pub(crate) fn fastscan32_lut_blocks_batch_scalar(
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    assert_eq!(luts.len(), out_u32.len(), "batch lut/out length mismatch");
    if luts.is_empty() {
        return;
    }
    for out in out_u32.iter_mut() {
        out.fill(0);
    }
    for (p, block) in packed_blocks.iter().enumerate() {
        for (v, &b) in block.0.iter().enumerate() {
            let lo = (b & 0x0F) as usize;
            let hi = (b >> 4) as usize;
            for (q, lut) in luts.iter().enumerate() {
                out_u32[q][v] += (lut[2 * p][lo] as u32) + (lut[2 * p + 1][hi] as u32);
            }
        }
    }
}
