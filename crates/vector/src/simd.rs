//! SIMD-accelerated vector distance and integer/binary scoring kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/vector` permitted to use `unsafe`.
//! Every `unsafe` block is gated behind explicit target/feature checks and
//! documented with a `// SAFETY:` proof.

#![deny(unsafe_op_in_unsafe_fn)]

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
            return unsafe { x86::l2_squared_f32_avx2(a, b) };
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
            return unsafe { x86::dot_f32_avx2(a, b) };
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
            let (dot, na, nb) = unsafe { x86::cosine_parts_f32_avx2(a, b) };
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
            return unsafe { x86::dot_i8_avx2(a, b) };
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
            return unsafe { x86::hamming_binary_avx2(a, b) };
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
                x86::fastscan32_lut_avx2(packed_codes, luts, out_u32);
            }
            return;
        }
    }

    fastscan32_lut_scalar(packed_codes, luts, out_u32);
}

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
        let lut_lo = &luts[2 * p];
        let lut_hi = &luts[2 * p + 1];
        for (v, &b) in chunk.iter().enumerate() {
            let lo = (b & 0x0F) as usize;
            let hi = (b >> 4) as usize;
            out_u32[v] += (lut_lo[lo] as u32) + (lut_hi[hi] as u32);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon {
    use std::arch::aarch64::{
        vaddq_f32, vaddvq_f32, vaddvq_s32, vaddvq_u32, vaddw_u8, vaddw_u16, vandq_u8, vcntq_u8,
        vdupq_n_f32, vdupq_n_s32, vdupq_n_u8, vdupq_n_u16, vdupq_n_u32, veorq_u8, vfmaq_f32,
        vget_high_s8, vget_high_u8, vget_high_u16, vget_low_s8, vget_low_u8, vget_low_u16,
        vld1q_f32, vld1q_s8, vld1q_u8, vmull_s8, vpadalq_s16, vpadalq_u16, vpaddlq_u8, vqtbl1q_u8,
        vshrq_n_u8, vst1q_u32, vsubq_f32,
    };

    use super::{dot_f32_scalar, dot_i8_scalar, hamming_binary_scalar, l2_squared_f32_scalar};

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);

        while offset + 8 <= len {
            // SAFETY: `offset + 8 <= len` keeps all 4-lane loads in bounds.
            let (a0, a1, b0, b1) = unsafe {
                (
                    vld1q_f32(ap.add(offset)),
                    vld1q_f32(ap.add(offset + 4)),
                    vld1q_f32(bp.add(offset)),
                    vld1q_f32(bp.add(offset + 4)),
                )
            };
            let d0 = vsubq_f32(a0, b0);
            let d1 = vsubq_f32(a1, b1);
            acc0 = vfmaq_f32(acc0, d0, d0);
            acc1 = vfmaq_f32(acc1, d1, d1);
            offset += 8;
        }
        while offset + 4 <= len {
            // SAFETY: `offset + 4 <= len` keeps the 4-lane loads in bounds.
            let (a0, b0) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
            let d0 = vsubq_f32(a0, b0);
            acc0 = vfmaq_f32(acc0, d0, d0);
            offset += 4;
        }
        let mut sum = vaddvq_f32(vaddq_f32(acc0, acc1));
        if offset < len {
            sum += l2_squared_f32_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);

        while offset + 8 <= len {
            // SAFETY: `offset + 8 <= len` keeps all 4-lane loads in bounds.
            let (a0, a1, b0, b1) = unsafe {
                (
                    vld1q_f32(ap.add(offset)),
                    vld1q_f32(ap.add(offset + 4)),
                    vld1q_f32(bp.add(offset)),
                    vld1q_f32(bp.add(offset + 4)),
                )
            };
            acc0 = vfmaq_f32(acc0, a0, b0);
            acc1 = vfmaq_f32(acc1, a1, b1);
            offset += 8;
        }
        while offset + 4 <= len {
            // SAFETY: `offset + 4 <= len` keeps the 4-lane loads in bounds.
            let (a0, b0) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
            acc0 = vfmaq_f32(acc0, a0, b0);
            offset += 4;
        }
        let mut sum = vaddvq_f32(vaddq_f32(acc0, acc1));
        if offset < len {
            sum += dot_f32_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn cosine_parts_f32(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut dot_acc = vdupq_n_f32(0.0);
        let mut na_acc = vdupq_n_f32(0.0);
        let mut nb_acc = vdupq_n_f32(0.0);

        while offset + 4 <= len {
            // SAFETY: `offset + 4 <= len` keeps both 4-lane loads in bounds.
            let (va, vb) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
            dot_acc = vfmaq_f32(dot_acc, va, vb);
            na_acc = vfmaq_f32(na_acc, va, va);
            nb_acc = vfmaq_f32(nb_acc, vb, vb);
            offset += 4;
        }
        let mut dot = vaddvq_f32(dot_acc);
        let mut na = vaddvq_f32(na_acc);
        let mut nb = vaddvq_f32(nb_acc);
        for (&x, &y) in a[offset..].iter().zip(b[offset..].iter()) {
            dot += x * y;
            na += x * x;
            nb += y * y;
        }
        (dot, na, nb)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc = vdupq_n_s32(0);

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps both 16-byte loads in bounds.
            let (va, vb) = unsafe { (vld1q_s8(ap.add(offset)), vld1q_s8(bp.add(offset))) };
            let p_lo = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
            let p_hi = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
            acc = vpadalq_s16(acc, p_lo);
            acc = vpadalq_s16(acc, p_hi);
            offset += 16;
        }
        let mut sum = vaddvq_s32(acc);
        if offset < len {
            sum += dot_i8_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn hamming_binary(a: &[u8], b: &[u8]) -> u32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc = vdupq_n_u32(0);

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps both 16-byte loads in bounds.
            let (va, vb) = unsafe { (vld1q_u8(ap.add(offset)), vld1q_u8(bp.add(offset))) };
            let bits = vcntq_u8(veorq_u8(va, vb));
            acc = vpadalq_u16(acc, vpaddlq_u8(bits));
            offset += 16;
        }
        let mut total = vaddvq_u32(acc);
        if offset < len {
            total += hamming_binary_scalar(&a[offset..], &b[offset..]);
        }
        total
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn fastscan32_lut_neon(
        packed_codes: &[u8],
        luts: &[[u8; 16]],
        out_u32: &mut [u32; 32],
    ) {
        assert_eq!(luts.len() % 2, 0, "fastscan32 luts len must be even");
        let num_pairs = luts.len() / 2;
        assert_eq!(
            packed_codes.len(),
            num_pairs * 32,
            "fastscan32 packed_codes length mismatch"
        );
        let mask_0f = vdupq_n_u8(0x0F);
        let mut acc32 = [vdupq_n_u32(0); 8];
        let code_ptr = packed_codes.as_ptr();

        let mut pair_idx = 0usize;
        while pair_idx < num_pairs {
            let chunk_end = (pair_idx + 128).min(num_pairs);
            let mut acc16_0 = vdupq_n_u16(0);
            let mut acc16_1 = vdupq_n_u16(0);
            let mut acc16_2 = vdupq_n_u16(0);
            let mut acc16_3 = vdupq_n_u16(0);

            while pair_idx < chunk_end {
                // SAFETY: `pair_idx < num_pairs` and `packed_codes.len() == num_pairs * 32`,
                // so `code_ptr.add(pair_idx * 32)` has 32 valid bytes, and `luts[2 * pair_idx]`
                // and `luts[2 * pair_idx + 1]` are 16-byte arrays within bounds.
                let (c0, c1, lut_lo, lut_hi) = unsafe {
                    (
                        vld1q_u8(code_ptr.add(pair_idx * 32)),
                        vld1q_u8(code_ptr.add(pair_idx * 32 + 16)),
                        vld1q_u8(luts.get_unchecked(2 * pair_idx).as_ptr()),
                        vld1q_u8(luts.get_unchecked(2 * pair_idx + 1).as_ptr()),
                    )
                };
                let lo0 = vandq_u8(c0, mask_0f);
                let hi0 = vshrq_n_u8::<4>(c0);
                let lo1 = vandq_u8(c1, mask_0f);
                let hi1 = vshrq_n_u8::<4>(c1);

                let r_lo0 = vqtbl1q_u8(lut_lo, lo0);
                let r_hi0 = vqtbl1q_u8(lut_hi, hi0);
                let r_lo1 = vqtbl1q_u8(lut_lo, lo1);
                let r_hi1 = vqtbl1q_u8(lut_hi, hi1);

                acc16_0 = vaddw_u8(acc16_0, vget_low_u8(r_lo0));
                acc16_0 = vaddw_u8(acc16_0, vget_low_u8(r_hi0));
                acc16_1 = vaddw_u8(acc16_1, vget_high_u8(r_lo0));
                acc16_1 = vaddw_u8(acc16_1, vget_high_u8(r_hi0));
                acc16_2 = vaddw_u8(acc16_2, vget_low_u8(r_lo1));
                acc16_2 = vaddw_u8(acc16_2, vget_low_u8(r_hi1));
                acc16_3 = vaddw_u8(acc16_3, vget_high_u8(r_lo1));
                acc16_3 = vaddw_u8(acc16_3, vget_high_u8(r_hi1));

                pair_idx += 1;
            }

            acc32[0] = vaddw_u16(acc32[0], vget_low_u16(acc16_0));
            acc32[1] = vaddw_u16(acc32[1], vget_high_u16(acc16_0));
            acc32[2] = vaddw_u16(acc32[2], vget_low_u16(acc16_1));
            acc32[3] = vaddw_u16(acc32[3], vget_high_u16(acc16_1));
            acc32[4] = vaddw_u16(acc32[4], vget_low_u16(acc16_2));
            acc32[5] = vaddw_u16(acc32[5], vget_high_u16(acc16_2));
            acc32[6] = vaddw_u16(acc32[6], vget_low_u16(acc16_3));
            acc32[7] = vaddw_u16(acc32[7], vget_high_u16(acc16_3));
        }

        let out_ptr = out_u32.as_mut_ptr();
        for (i, acc) in acc32.into_iter().enumerate() {
            // SAFETY: `out_u32` has 32 `u32` elements and `i < 8`, so `out_ptr.add(i * 4)`
            // points to 4 valid `u32` elements inside `out_u32`.
            unsafe { vst1q_u32(out_ptr.add(i * 4), acc) };
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod x86 {
    use std::arch::x86_64::{
        __m128i, __m256, __m256i, _mm_add_epi32, _mm_add_epi64, _mm_add_ps, _mm_cvtsi128_si32,
        _mm_cvtsi128_si64, _mm_cvtss_f32, _mm_extract_epi64, _mm_hadd_ps, _mm_loadu_si128,
        _mm_shuffle_epi32, _mm_unpackhi_epi64, _mm256_add_epi8, _mm256_add_epi16, _mm256_add_epi32,
        _mm256_add_epi64, _mm256_add_ps, _mm256_and_si256, _mm256_castps256_ps128,
        _mm256_castsi256_si128, _mm256_cvtepi8_epi16, _mm256_cvtepu16_epi32, _mm256_extractf128_ps,
        _mm256_extracti128_si256, _mm256_fmadd_ps, _mm256_loadu_ps, _mm256_loadu_si256,
        _mm256_madd_epi16, _mm256_sad_epu8, _mm256_set_m128i, _mm256_set1_epi8, _mm256_setr_epi8,
        _mm256_setzero_ps, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16,
        _mm256_storeu_si256, _mm256_sub_ps, _mm256_unpackhi_epi8, _mm256_unpacklo_epi8,
        _mm256_xor_si256,
    };

    use super::{dot_f32_scalar, dot_i8_scalar, hamming_binary_scalar, l2_squared_f32_scalar};

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn hsum_ps(v: __m256) -> f32 {
        let hi = _mm256_extractf128_ps::<1>(v);
        let lo = _mm256_castps256_ps128(v);
        let s = _mm_add_ps(lo, hi);
        let s = _mm_hadd_ps(s, s);
        let s = _mm_hadd_ps(s, s);
        _mm_cvtss_f32(s)
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn hsum_epi32(v: __m256i) -> i32 {
        let hi = _mm256_extracti128_si256::<1>(v);
        let lo = _mm256_castsi256_si128(v);
        let s128 = _mm_add_epi32(lo, hi);
        let hi64 = _mm_unpackhi_epi64(s128, s128);
        let s64 = _mm_add_epi32(s128, hi64);
        let hi32 = _mm_shuffle_epi32::<1>(s64);
        let s32 = _mm_add_epi32(s64, hi32);
        _mm_cvtsi128_si32(s32)
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn l2_squared_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps all 8-lane unaligned loads in bounds.
            let (a0, a1, b0, b1) = unsafe {
                (
                    _mm256_loadu_ps(ap.add(offset)),
                    _mm256_loadu_ps(ap.add(offset + 8)),
                    _mm256_loadu_ps(bp.add(offset)),
                    _mm256_loadu_ps(bp.add(offset + 8)),
                )
            };
            let d0 = _mm256_sub_ps(a0, b0);
            let d1 = _mm256_sub_ps(a1, b1);
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            acc1 = _mm256_fmadd_ps(d1, d1, acc1);
            offset += 16;
        }
        while offset + 8 <= len {
            // SAFETY: `offset + 8 <= len` keeps the 8-lane unaligned loads in bounds.
            let (a0, b0) = unsafe {
                (
                    _mm256_loadu_ps(ap.add(offset)),
                    _mm256_loadu_ps(bp.add(offset)),
                )
            };
            let d0 = _mm256_sub_ps(a0, b0);
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            offset += 8;
        }
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut sum = unsafe { hsum_ps(_mm256_add_ps(acc0, acc1)) };
        if offset < len {
            sum += l2_squared_f32_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn dot_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps all 8-lane unaligned loads in bounds.
            let (a0, a1, b0, b1) = unsafe {
                (
                    _mm256_loadu_ps(ap.add(offset)),
                    _mm256_loadu_ps(ap.add(offset + 8)),
                    _mm256_loadu_ps(bp.add(offset)),
                    _mm256_loadu_ps(bp.add(offset + 8)),
                )
            };
            acc0 = _mm256_fmadd_ps(a0, b0, acc0);
            acc1 = _mm256_fmadd_ps(a1, b1, acc1);
            offset += 16;
        }
        while offset + 8 <= len {
            // SAFETY: `offset + 8 <= len` keeps the 8-lane unaligned loads in bounds.
            let (a0, b0) = unsafe {
                (
                    _mm256_loadu_ps(ap.add(offset)),
                    _mm256_loadu_ps(bp.add(offset)),
                )
            };
            acc0 = _mm256_fmadd_ps(a0, b0, acc0);
            offset += 8;
        }
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut sum = unsafe { hsum_ps(_mm256_add_ps(acc0, acc1)) };
        if offset < len {
            sum += dot_f32_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn cosine_parts_f32_avx2(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut dot_acc = _mm256_setzero_ps();
        let mut na_acc = _mm256_setzero_ps();
        let mut nb_acc = _mm256_setzero_ps();

        while offset + 8 <= len {
            // SAFETY: `offset + 8 <= len` keeps both 8-lane unaligned loads in bounds.
            let (va, vb) = unsafe {
                (
                    _mm256_loadu_ps(ap.add(offset)),
                    _mm256_loadu_ps(bp.add(offset)),
                )
            };
            dot_acc = _mm256_fmadd_ps(va, vb, dot_acc);
            na_acc = _mm256_fmadd_ps(va, va, na_acc);
            nb_acc = _mm256_fmadd_ps(vb, vb, nb_acc);
            offset += 8;
        }
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut dot = unsafe { hsum_ps(dot_acc) };
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut na = unsafe { hsum_ps(na_acc) };
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut nb = unsafe { hsum_ps(nb_acc) };
        for (&x, &y) in a[offset..].iter().zip(b[offset..].iter()) {
            dot += x * y;
            na += x * x;
            nb += y * y;
        }
        (dot, na, nb)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn dot_i8_avx2(a: &[i8], b: &[i8]) -> i32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc = _mm256_setzero_si256();

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps both 16-byte unaligned loads in bounds.
            let (va128, vb128) = unsafe {
                (
                    _mm_loadu_si128(ap.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(bp.add(offset).cast::<__m128i>()),
                )
            };
            let va16 = _mm256_cvtepi8_epi16(va128);
            let vb16 = _mm256_cvtepi8_epi16(vb128);
            acc = _mm256_add_epi32(acc, _mm256_madd_epi16(va16, vb16));
            offset += 16;
        }
        // SAFETY: AVX2 is active in this `target_feature` function.
        let mut sum = unsafe { hsum_epi32(acc) };
        if offset < len {
            sum += dot_i8_scalar(&a[offset..], &b[offset..]);
        }
        sum
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hamming_binary_avx2(a: &[u8], b: &[u8]) -> u32 {
        let len = a.len();
        let ap = a.as_ptr();
        let bp = b.as_ptr();
        let mut offset = 0usize;
        let mut acc = _mm256_setzero_si256();
        let zero = _mm256_setzero_si256();
        let mask_0f = _mm256_set1_epi8(0x0F);
        let lut = _mm256_setr_epi8(
            0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2,
            3, 3, 4,
        );

        while offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps both 32-byte unaligned loads in bounds.
            let (va, vb) = unsafe {
                (
                    _mm256_loadu_si256(ap.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(bp.add(offset).cast::<__m256i>()),
                )
            };
            let x = _mm256_xor_si256(va, vb);
            let lo = _mm256_and_si256(x, mask_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask_0f);
            let pop = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo), _mm256_shuffle_epi8(lut, hi));
            acc = _mm256_add_epi64(acc, _mm256_sad_epu8(pop, zero));
            offset += 32;
        }
        let hi = _mm256_extracti128_si256::<1>(acc);
        let lo = _mm256_castsi256_si128(acc);
        let s128 = _mm_add_epi64(lo, hi);
        let mut total =
            (_mm_cvtsi128_si64(s128) as u64 + _mm_extract_epi64::<1>(s128) as u64) as u32;
        if offset < len {
            total += hamming_binary_scalar(&a[offset..], &b[offset..]);
        }
        total
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn fastscan32_lut_avx2(
        packed_codes: &[u8],
        luts: &[[u8; 16]],
        out_u32: &mut [u32; 32],
    ) {
        assert_eq!(luts.len() % 2, 0, "fastscan32 luts len must be even");
        let num_pairs = luts.len() / 2;
        assert_eq!(
            packed_codes.len(),
            num_pairs * 32,
            "fastscan32 packed_codes length mismatch"
        );
        let mask_0f = _mm256_set1_epi8(0x0F);
        let zero = _mm256_setzero_si256();
        let mut acc_0_7 = _mm256_setzero_si256();
        let mut acc_8_15 = _mm256_setzero_si256();
        let mut acc_16_23 = _mm256_setzero_si256();
        let mut acc_24_31 = _mm256_setzero_si256();
        let code_ptr = packed_codes.as_ptr();

        let mut pair_idx = 0usize;
        while pair_idx < num_pairs {
            let chunk_end = (pair_idx + 128).min(num_pairs);
            let mut acc_lo16 = _mm256_setzero_si256();
            let mut acc_hi16 = _mm256_setzero_si256();

            while pair_idx < chunk_end {
                // SAFETY: `pair_idx < num_pairs` and `packed_codes.len() == num_pairs * 32`,
                // so `code_ptr.add(pair_idx * 32)` has 32 valid bytes, and `luts[2 * pair_idx]`
                // and `luts[2 * pair_idx + 1]` are 16-byte arrays within bounds.
                let (codes, lut128_lo, lut128_hi) = unsafe {
                    (
                        _mm256_loadu_si256(code_ptr.add(pair_idx * 32).cast::<__m256i>()),
                        _mm_loadu_si128(
                            luts.get_unchecked(2 * pair_idx).as_ptr().cast::<__m128i>(),
                        ),
                        _mm_loadu_si128(
                            luts.get_unchecked(2 * pair_idx + 1)
                                .as_ptr()
                                .cast::<__m128i>(),
                        ),
                    )
                };
                let lut256_lo = _mm256_set_m128i(lut128_lo, lut128_lo);
                let lut256_hi = _mm256_set_m128i(lut128_hi, lut128_hi);
                let lo_idx = _mm256_and_si256(codes, mask_0f);
                let hi_idx = _mm256_and_si256(_mm256_srli_epi16::<4>(codes), mask_0f);
                let res_lo = _mm256_shuffle_epi8(lut256_lo, lo_idx);
                let res_hi = _mm256_shuffle_epi8(lut256_hi, hi_idx);

                acc_lo16 = _mm256_add_epi16(acc_lo16, _mm256_unpacklo_epi8(res_lo, zero));
                acc_lo16 = _mm256_add_epi16(acc_lo16, _mm256_unpacklo_epi8(res_hi, zero));
                acc_hi16 = _mm256_add_epi16(acc_hi16, _mm256_unpackhi_epi8(res_lo, zero));
                acc_hi16 = _mm256_add_epi16(acc_hi16, _mm256_unpackhi_epi8(res_hi, zero));

                pair_idx += 1;
            }

            acc_0_7 = _mm256_add_epi32(
                acc_0_7,
                _mm256_cvtepu16_epi32(_mm256_castsi256_si128(acc_lo16)),
            );
            acc_8_15 = _mm256_add_epi32(
                acc_8_15,
                _mm256_cvtepu16_epi32(_mm256_castsi256_si128(acc_hi16)),
            );
            acc_16_23 = _mm256_add_epi32(
                acc_16_23,
                _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(acc_lo16)),
            );
            acc_24_31 = _mm256_add_epi32(
                acc_24_31,
                _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(acc_hi16)),
            );
        }

        let out_ptr = out_u32.as_mut_ptr();
        // SAFETY: `out_u32` has 32 `u32` elements (`128` bytes), so storing four unaligned
        // 32-byte `__m256i` chunks at offsets `0, 8, 16, 24` is in bounds.
        unsafe {
            _mm256_storeu_si256(out_ptr.cast::<__m256i>(), acc_0_7);
            _mm256_storeu_si256(out_ptr.add(8).cast::<__m256i>(), acc_8_15);
            _mm256_storeu_si256(out_ptr.add(16).cast::<__m256i>(), acc_16_23);
            _mm256_storeu_si256(out_ptr.add(24).cast::<__m256i>(), acc_24_31);
        }
    }
}
