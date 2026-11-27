//! SIMD-accelerated vector distance and integer/binary scoring kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/vector` permitted to use `unsafe`.
//! Every `unsafe` block is gated behind explicit target/feature checks and
//! documented with a `// SAFETY:` proof.

#![deny(unsafe_op_in_unsafe_fn)]

mod scalar;

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx2;

use crate::fastscan::AlignedBlock32;

#[allow(unused_imports)]
pub(crate) use scalar::{
    cosine_distance_f32_scalar, dot_f32_scalar, dot_i8_scalar, fastscan32_lut_blocks_scalar,
    fastscan32_lut_scalar, finish_cosine_distance, hamming_binary_scalar, l2_squared_f32_scalar,
};

/// Computes squared L2 distance `sum((a[i] - b[i])^2)` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "l2_squared_f32 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::l2_squared_f32(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::l2_squared_f32_avx2(a, b) };
        }
    }

    l2_squared_f32_scalar(a, b)
}

/// Computes inner product `sum(a[i] * b[i])` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "dot_f32 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::dot_f32(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::dot_f32_avx2(a, b) };
        }
    }

    dot_f32_scalar(a, b)
}

/// Computes cosine distance `1.0 - cosine_similarity(a, b)`, returning `1.0` for zero norms.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn cosine_distance_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "cosine_distance_f32 length mismatch");
    if a.is_empty() {
        return 1.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { neon::cosine_parts_f32(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { avx2::cosine_parts_f32_avx2(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    cosine_distance_f32_scalar(a, b)
}

/// Computes exact `i32` inner product of signed `i8` slices.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8 length mismatch");
    if a.is_empty() {
        return 0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::dot_i8(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::dot_i8_avx2(a, b) };
        }
    }

    dot_i8_scalar(a, b)
}

/// Reinterprets two byte slices as signed `i8` slices and computes [`dot_i8`].
pub(crate) fn dot_i8_bytes(a: &[u8], b: &[u8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8_bytes length mismatch");
    #[allow(unsafe_code)]
    // SAFETY: `u8` and `i8` have identical size (1) and alignment (1), all bit patterns
    // are valid for `i8`, and the pointers/lengths come directly from valid slices.
    let (ai, bi) = unsafe {
        (
            std::slice::from_raw_parts(a.as_ptr().cast::<i8>(), a.len()),
            std::slice::from_raw_parts(b.as_ptr().cast::<i8>(), b.len()),
        )
    };
    dot_i8(ai, bi)
}

/// Computes binary Hamming distance (bit population count of `a[i] ^ b[i]`).
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn hamming_binary(a: &[u8], b: &[u8]) -> u32 {
    assert_eq!(a.len(), b.len(), "hamming_binary length mismatch");
    if a.is_empty() {
        return 0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::hamming_binary(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::hamming_binary_avx2(a, b) };
        }
    }

    hamming_binary_scalar(a, b)
}

/// Accumulates 4-bit FastScan32 LUT lookups across `packed_codes` (transposed 32-vector block)
/// and per-dimension `[u8; 16]` lookup tables `luts` into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or `packed_codes.len() != (luts.len() / 2) * 32`.
pub fn fastscan32_accumulate(packed_codes: &[u8], luts: &[[u8; 16]], out_u32: &mut [u32; 32]) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan32_accumulate requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_codes.len(),
        num_pairs * 32,
        "fastscan32_accumulate packed_codes length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // `luts.len()` is even, and `packed_codes.len() == (luts.len() / 2) * 32`.
            unsafe {
                neon::fastscan32_lut_neon(packed_codes, luts, out_u32);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // `luts.len()` is even, and `packed_codes.len() == (luts.len() / 2) * 32`.
            unsafe {
                avx2::fastscan32_lut_avx2(packed_codes, luts, out_u32);
            }
            return;
        }
    }

    fastscan32_lut_scalar(packed_codes, luts, out_u32);
}

/// Accumulates 4-bit FastScan32 LUT lookups across 32-byte-aligned `packed_blocks`
/// and per-dimension `[u8; 16]` lookup tables `luts` into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or `packed_blocks.len() != luts.len() / 2`.
pub fn fastscan32_accumulate_blocks(
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan32_accumulate_blocks requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_accumulate_blocks packed_blocks length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // `luts.len()` is even, and `packed_blocks.len() == luts.len() / 2`.
            unsafe {
                neon::fastscan32_lut_blocks_neon(packed_blocks, luts, out_u32);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // `luts.len()` is even, and `packed_blocks.len() == luts.len() / 2`.
            unsafe {
                avx2::fastscan32_lut_blocks_avx2(packed_blocks, luts, out_u32);
            }
            return;
        }
    }

    fastscan32_lut_blocks_scalar(packed_blocks, luts, out_u32);
}
