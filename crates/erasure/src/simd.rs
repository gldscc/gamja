//! SIMD-accelerated `GF(2^8)` slice kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/erasure` permitted to use `unsafe`.
//! Every `unsafe` block is gated behind explicit target/feature checks and
//! documented with a `// SAFETY:` proof.

#![deny(unsafe_op_in_unsafe_fn)]

use crate::galois::gf_mul_table;

/// Computes `dst[i] ^= src[i]` for every byte in `dst` and `src`.
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub fn xor_slices(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "xor_slices length mismatch");
    if dst.is_empty() {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::xor_slices(dst, src);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::xor_slices_avx2(dst, src);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            #[allow(unsafe_code)]
            // SAFETY: SSE2 support was verified via `is_x86_feature_detected!("sse2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::xor_slices_sse2(dst, src);
            }
            return;
        }
    }

    xor_slices_scalar(dst, src);
}

/// Computes `dst[i] ^= gf_mul(src[i], coeff)` for every byte in `dst` and `src`.
///
/// Fast-paths `coeff == 0` (no-op) and `coeff == 1` (pure SIMD XOR).
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub fn gf_mul_add(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_add length mismatch");
    if dst.is_empty() || coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_slices(dst, src);
        return;
    }

    let (lo, hi) = gf_mul_table(coeff);

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::gf_mul_add(dst, src, &lo, &hi);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::gf_mul_add_avx2(dst, src, &lo, &hi);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            #[allow(unsafe_code)]
            // SAFETY: SSSE3 support was verified via `is_x86_feature_detected!("ssse3")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::gf_mul_add_ssse3(dst, src, &lo, &hi);
            }
            return;
        }
    }

    gf_mul_add_table_scalar(dst, src, &lo, &hi);
}

/// Computes `dst[i] = gf_mul(src[i], coeff)` for every byte in `dst` and `src`.
///
/// Fast-paths `coeff == 0` (zero-fill) and `coeff == 1` (memcpy).
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub fn gf_mul_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_slice length mismatch");
    if dst.is_empty() {
        return;
    }
    if coeff == 0 {
        dst.fill(0);
        return;
    }
    if coeff == 1 {
        dst.copy_from_slice(src);
        return;
    }

    let (lo, hi) = gf_mul_table(coeff);

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::gf_mul_slice(dst, src, &lo, &hi);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::gf_mul_slice_avx2(dst, src, &lo, &hi);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            #[allow(unsafe_code)]
            // SAFETY: SSSE3 support was verified via `is_x86_feature_detected!("ssse3")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                x86::gf_mul_slice_ssse3(dst, src, &lo, &hi);
            }
            return;
        }
    }

    gf_mul_slice_table_scalar(dst, src, &lo, &hi);
}

/// Portable safe scalar XOR reference implementation.
pub(crate) fn xor_slices_scalar(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "xor_slices_scalar length mismatch");
    let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
    let (s_chunks, s_rem) = src.as_chunks::<8>();
    for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        let out = u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s);
        *d = out.to_ne_bytes();
    }
    for (d, &s) in d_rem.iter_mut().zip(s_rem.iter()) {
        *d ^= s;
    }
}

#[inline]
fn gf_mul_add_table_scalar(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[inline]
fn gf_mul_slice_table_scalar(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

/// Portable safe scalar multiply-accumulate reference implementation (used in tests).
#[cfg(test)]
pub(crate) fn gf_mul_add_scalar(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_add_scalar length mismatch");
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_slices_scalar(dst, src);
        return;
    }
    let (lo, hi) = gf_mul_table(coeff);
    gf_mul_add_table_scalar(dst, src, &lo, &hi);
}

/// Portable safe scalar multiply reference implementation (used in tests).
#[cfg(test)]
pub(crate) fn gf_mul_slice_scalar(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_slice_scalar length mismatch");
    if coeff == 0 {
        dst.fill(0);
        return;
    }
    if coeff == 1 {
        dst.copy_from_slice(src);
        return;
    }
    let (lo, hi) = gf_mul_table(coeff);
    gf_mul_slice_table_scalar(dst, src, &lo, &hi);
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon {
    use std::arch::aarch64::{
        vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
    };

    use super::{gf_mul_add_table_scalar, gf_mul_slice_table_scalar, xor_slices_scalar};

    /// 64-byte/iteration unrolled NEON XOR + 16-byte loop + scalar tail.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn xor_slices(dst: &mut [u8], src: &[u8]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        while offset + 64 <= len {
            // SAFETY: `offset + 64 <= len` guarantees all four 16-byte reads from
            // `dst_ptr` and `src_ptr` stay in bounds. `&mut [u8]` and `&[u8]` cannot alias.
            // `vld1q_u8` has byte alignment (1 byte).
            let (d0, d1, d2, d3, s0, s1, s2, s3) = unsafe {
                (
                    vld1q_u8(dst_ptr.add(offset)),
                    vld1q_u8(dst_ptr.add(offset + 16)),
                    vld1q_u8(dst_ptr.add(offset + 32)),
                    vld1q_u8(dst_ptr.add(offset + 48)),
                    vld1q_u8(src_ptr.add(offset)),
                    vld1q_u8(src_ptr.add(offset + 16)),
                    vld1q_u8(src_ptr.add(offset + 32)),
                    vld1q_u8(src_ptr.add(offset + 48)),
                )
            };
            let r0 = veorq_u8(d0, s0);
            let r1 = veorq_u8(d1, s1);
            let r2 = veorq_u8(d2, s2);
            let r3 = veorq_u8(d3, s3);
            // SAFETY: Same in-bounds and non-aliasing guarantees as the loads above;
            // `vst1q_u8` has byte alignment (1 byte).
            unsafe {
                vst1q_u8(dst_ptr.add(offset), r0);
                vst1q_u8(dst_ptr.add(offset + 16), r1);
                vst1q_u8(dst_ptr.add(offset + 32), r2);
                vst1q_u8(dst_ptr.add(offset + 48), r3);
            }
            offset += 64;
        }

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte load/store strictly in bounds.
            unsafe {
                let d = vld1q_u8(dst_ptr.add(offset));
                let s = vld1q_u8(src_ptr.add(offset));
                vst1q_u8(dst_ptr.add(offset), veorq_u8(d, s));
            }
            offset += 16;
        }

        if offset < len {
            xor_slices_scalar(&mut dst[offset..], &src[offset..]);
        }
    }

    /// 2x unrolled 32-byte/iteration NEON split-nibble `vqtbl1q_u8` multiply-accumulate
    /// + 16-byte step + scalar tail.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn gf_mul_add(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, so 16-byte unaligned loads are in bounds.
        let (tbl_lo, tbl_hi) = unsafe { (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr())) };
        let mask = vdupq_n_u8(0x0F);

        while offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps all 16-byte loads in bounds of `dst` and `src`.
            let (s0, s1, d0, d1) = unsafe {
                (
                    vld1q_u8(src_ptr.add(offset)),
                    vld1q_u8(src_ptr.add(offset + 16)),
                    vld1q_u8(dst_ptr.add(offset)),
                    vld1q_u8(dst_ptr.add(offset + 16)),
                )
            };

            let lo0 = vandq_u8(s0, mask);
            let hi0 = vshrq_n_u8::<4>(s0);
            let lo1 = vandq_u8(s1, mask);
            let hi1 = vshrq_n_u8::<4>(s1);

            let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
            let p1 = veorq_u8(vqtbl1q_u8(tbl_lo, lo1), vqtbl1q_u8(tbl_hi, hi1));

            let out0 = veorq_u8(d0, p0);
            let out1 = veorq_u8(d1, p1);

            // SAFETY: `offset + 32 <= len` keeps both 16-byte stores strictly in bounds of `dst`.
            unsafe {
                vst1q_u8(dst_ptr.add(offset), out0);
                vst1q_u8(dst_ptr.add(offset + 16), out1);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte loads in bounds of `dst` and `src`.
            let (s0, d0) =
                unsafe { (vld1q_u8(src_ptr.add(offset)), vld1q_u8(dst_ptr.add(offset))) };
            let lo0 = vandq_u8(s0, mask);
            let hi0 = vshrq_n_u8::<4>(s0);
            let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
            let out0 = veorq_u8(d0, p0);
            // SAFETY: `offset + 16 <= len` keeps the 16-byte store strictly in bounds of `dst`.
            unsafe {
                vst1q_u8(dst_ptr.add(offset), out0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_add_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }

    /// 2x unrolled 32-byte/iteration NEON split-nibble `vqtbl1q_u8` multiply
    /// + 16-byte step + scalar tail.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn gf_mul_slice(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, so 16-byte unaligned loads are in bounds.
        let (tbl_lo, tbl_hi) = unsafe { (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr())) };
        let mask = vdupq_n_u8(0x0F);

        while offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps both 16-byte loads in bounds of `src`.
            let (s0, s1) = unsafe {
                (
                    vld1q_u8(src_ptr.add(offset)),
                    vld1q_u8(src_ptr.add(offset + 16)),
                )
            };

            let lo0 = vandq_u8(s0, mask);
            let hi0 = vshrq_n_u8::<4>(s0);
            let lo1 = vandq_u8(s1, mask);
            let hi1 = vshrq_n_u8::<4>(s1);

            let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
            let p1 = veorq_u8(vqtbl1q_u8(tbl_lo, lo1), vqtbl1q_u8(tbl_hi, hi1));

            // SAFETY: `offset + 32 <= len` keeps both 16-byte stores strictly in bounds of `dst`.
            unsafe {
                vst1q_u8(dst_ptr.add(offset), p0);
                vst1q_u8(dst_ptr.add(offset + 16), p1);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte load in bounds of `src`.
            let s0 = unsafe { vld1q_u8(src_ptr.add(offset)) };
            let lo0 = vandq_u8(s0, mask);
            let hi0 = vshrq_n_u8::<4>(s0);
            let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
            // SAFETY: `offset + 16 <= len` keeps the 16-byte store strictly in bounds of `dst`.
            unsafe {
                vst1q_u8(dst_ptr.add(offset), p0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_slice_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod x86 {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_shuffle_epi8,
        _mm_srli_epi16, _mm_storeu_si128, _mm_xor_si128, _mm256_and_si256,
        _mm256_broadcastsi128_si256, _mm256_loadu_si256, _mm256_set1_epi8, _mm256_shuffle_epi8,
        _mm256_srli_epi16, _mm256_storeu_si256, _mm256_xor_si256,
    };

    use super::{gf_mul_add_table_scalar, gf_mul_slice_table_scalar, xor_slices_scalar};

    /// 64-byte/iteration AVX2 XOR + 32-byte + 16-byte + scalar tail.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn xor_slices_avx2(dst: &mut [u8], src: &[u8]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        while offset + 64 <= len {
            // SAFETY: `offset + 64 <= len` keeps all 32-byte unaligned loads in bounds
            // of disjoint `dst` and `src`.
            let (d0, d1, s0, s1) = unsafe {
                (
                    _mm256_loadu_si256(dst_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(dst_ptr.add(offset + 32).cast::<__m256i>()),
                    _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(src_ptr.add(offset + 32).cast::<__m256i>()),
                )
            };
            let r0 = _mm256_xor_si256(d0, s0);
            let r1 = _mm256_xor_si256(d1, s1);
            // SAFETY: `offset + 64 <= len` keeps both 32-byte unaligned stores in bounds.
            unsafe {
                _mm256_storeu_si256(dst_ptr.add(offset).cast::<__m256i>(), r0);
                _mm256_storeu_si256(dst_ptr.add(offset + 32).cast::<__m256i>(), r1);
            }
            offset += 64;
        }

        if offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps the 32-byte unaligned load/store in bounds.
            unsafe {
                let d = _mm256_loadu_si256(dst_ptr.add(offset).cast::<__m256i>());
                let s = _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>());
                _mm256_storeu_si256(
                    dst_ptr.add(offset).cast::<__m256i>(),
                    _mm256_xor_si256(d, s),
                );
            }
            offset += 32;
        }

        if offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned load/store in bounds.
            unsafe {
                let d = _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>());
                let s = _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>());
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), _mm_xor_si128(d, s));
            }
            offset += 16;
        }

        if offset < len {
            xor_slices_scalar(&mut dst[offset..], &src[offset..]);
        }
    }

    /// 64-byte/iteration SSE2 XOR + 16-byte loop + scalar tail.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn xor_slices_sse2(dst: &mut [u8], src: &[u8]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        while offset + 64 <= len {
            // SAFETY: `offset + 64 <= len` keeps all four 16-byte unaligned loads in bounds.
            let (d0, d1, d2, d3, s0, s1, s2, s3) = unsafe {
                (
                    _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset + 16).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset + 32).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset + 48).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset + 16).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset + 32).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset + 48).cast::<__m128i>()),
                )
            };
            let r0 = _mm_xor_si128(d0, s0);
            let r1 = _mm_xor_si128(d1, s1);
            let r2 = _mm_xor_si128(d2, s2);
            let r3 = _mm_xor_si128(d3, s3);
            // SAFETY: `offset + 64 <= len` keeps all four 16-byte unaligned stores in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), r0);
                _mm_storeu_si128(dst_ptr.add(offset + 16).cast::<__m128i>(), r1);
                _mm_storeu_si128(dst_ptr.add(offset + 32).cast::<__m128i>(), r2);
                _mm_storeu_si128(dst_ptr.add(offset + 48).cast::<__m128i>(), r3);
            }
            offset += 64;
        }

        while offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned load/store in bounds.
            unsafe {
                let d = _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>());
                let s = _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>());
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), _mm_xor_si128(d, s));
            }
            offset += 16;
        }

        if offset < len {
            xor_slices_scalar(&mut dst[offset..], &src[offset..]);
        }
    }

    /// AVX2 split-nibble `_mm256_shuffle_epi8` multiply-accumulate (2x32B + 32B + 16B + tail).
    /// Masks `_mm256_srli_epi16::<4>` with `0x0F` so upper-nibble lookup indices stay in `0..=15`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn gf_mul_add_avx2(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, valid for 16-byte unaligned loads.
        let (lo_128, hi_128) = unsafe {
            (
                _mm_loadu_si128(lo.as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(hi.as_ptr().cast::<__m128i>()),
            )
        };
        let tbl_lo = _mm256_broadcastsi128_si256(lo_128);
        let tbl_hi = _mm256_broadcastsi128_si256(hi_128);
        let mask256 = _mm256_set1_epi8(0x0F);

        while offset + 64 <= len {
            // SAFETY: `offset + 64 <= len` keeps all 32-byte unaligned loads in bounds.
            let (s0, s1, d0, d1) = unsafe {
                (
                    _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(src_ptr.add(offset + 32).cast::<__m256i>()),
                    _mm256_loadu_si256(dst_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(dst_ptr.add(offset + 32).cast::<__m256i>()),
                )
            };

            let lo0 = _mm256_and_si256(s0, mask256);
            let hi0 = _mm256_and_si256(_mm256_srli_epi16::<4>(s0), mask256);
            let lo1 = _mm256_and_si256(s1, mask256);
            let hi1 = _mm256_and_si256(_mm256_srli_epi16::<4>(s1), mask256);

            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );
            let p1 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo1),
                _mm256_shuffle_epi8(tbl_hi, hi1),
            );

            let out0 = _mm256_xor_si256(d0, p0);
            let out1 = _mm256_xor_si256(d1, p1);

            // SAFETY: `offset + 64 <= len` keeps both 32-byte unaligned stores in bounds.
            unsafe {
                _mm256_storeu_si256(dst_ptr.add(offset).cast::<__m256i>(), out0);
                _mm256_storeu_si256(dst_ptr.add(offset + 32).cast::<__m256i>(), out1);
            }
            offset += 64;
        }

        if offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps the 32-byte unaligned loads in bounds.
            let (s0, d0) = unsafe {
                (
                    _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(dst_ptr.add(offset).cast::<__m256i>()),
                )
            };
            let lo0 = _mm256_and_si256(s0, mask256);
            let hi0 = _mm256_and_si256(_mm256_srli_epi16::<4>(s0), mask256);
            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );
            let out0 = _mm256_xor_si256(d0, p0);
            // SAFETY: `offset + 32 <= len` keeps the 32-byte unaligned store in bounds.
            unsafe {
                _mm256_storeu_si256(dst_ptr.add(offset).cast::<__m256i>(), out0);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            let mask128 = _mm_set1_epi8(0x0F);
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned loads in bounds.
            let (s0, d0) = unsafe {
                (
                    _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>()),
                )
            };
            let lo0 = _mm_and_si128(s0, mask128);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask128);
            let p0 = _mm_xor_si128(_mm_shuffle_epi8(lo_128, lo0), _mm_shuffle_epi8(hi_128, hi0));
            let out0 = _mm_xor_si128(d0, p0);
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned store in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), out0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_add_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }

    /// AVX2 split-nibble `_mm256_shuffle_epi8` multiply (2x32B + 32B + 16B + tail).
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn gf_mul_slice_avx2(
        dst: &mut [u8],
        src: &[u8],
        lo: &[u8; 16],
        hi: &[u8; 16],
    ) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, valid for 16-byte unaligned loads.
        let (lo_128, hi_128) = unsafe {
            (
                _mm_loadu_si128(lo.as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(hi.as_ptr().cast::<__m128i>()),
            )
        };
        let tbl_lo = _mm256_broadcastsi128_si256(lo_128);
        let tbl_hi = _mm256_broadcastsi128_si256(hi_128);
        let mask256 = _mm256_set1_epi8(0x0F);

        while offset + 64 <= len {
            // SAFETY: `offset + 64 <= len` keeps both 32-byte unaligned loads in bounds.
            let (s0, s1) = unsafe {
                (
                    _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>()),
                    _mm256_loadu_si256(src_ptr.add(offset + 32).cast::<__m256i>()),
                )
            };

            let lo0 = _mm256_and_si256(s0, mask256);
            let hi0 = _mm256_and_si256(_mm256_srli_epi16::<4>(s0), mask256);
            let lo1 = _mm256_and_si256(s1, mask256);
            let hi1 = _mm256_and_si256(_mm256_srli_epi16::<4>(s1), mask256);

            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );
            let p1 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo1),
                _mm256_shuffle_epi8(tbl_hi, hi1),
            );

            // SAFETY: `offset + 64 <= len` keeps both 32-byte unaligned stores in bounds.
            unsafe {
                _mm256_storeu_si256(dst_ptr.add(offset).cast::<__m256i>(), p0);
                _mm256_storeu_si256(dst_ptr.add(offset + 32).cast::<__m256i>(), p1);
            }
            offset += 64;
        }

        if offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps the 32-byte unaligned load in bounds.
            let s0 = unsafe { _mm256_loadu_si256(src_ptr.add(offset).cast::<__m256i>()) };
            let lo0 = _mm256_and_si256(s0, mask256);
            let hi0 = _mm256_and_si256(_mm256_srli_epi16::<4>(s0), mask256);
            let p0 = _mm256_xor_si256(
                _mm256_shuffle_epi8(tbl_lo, lo0),
                _mm256_shuffle_epi8(tbl_hi, hi0),
            );
            // SAFETY: `offset + 32 <= len` keeps the 32-byte unaligned store in bounds.
            unsafe {
                _mm256_storeu_si256(dst_ptr.add(offset).cast::<__m256i>(), p0);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            let mask128 = _mm_set1_epi8(0x0F);
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned load in bounds.
            let s0 = unsafe { _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()) };
            let lo0 = _mm_and_si128(s0, mask128);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask128);
            let p0 = _mm_xor_si128(_mm_shuffle_epi8(lo_128, lo0), _mm_shuffle_epi8(hi_128, hi0));
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned store in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), p0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_slice_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }

    /// SSSE3 split-nibble `_mm_shuffle_epi8` multiply-accumulate (2x16B + 16B + tail).
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn gf_mul_add_ssse3(
        dst: &mut [u8],
        src: &[u8],
        lo: &[u8; 16],
        hi: &[u8; 16],
    ) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, valid for 16-byte unaligned loads.
        let (tbl_lo, tbl_hi) = unsafe {
            (
                _mm_loadu_si128(lo.as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(hi.as_ptr().cast::<__m128i>()),
            )
        };
        let mask = _mm_set1_epi8(0x0F);

        while offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps all 16-byte unaligned loads in bounds.
            let (s0, s1, d0, d1) = unsafe {
                (
                    _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset + 16).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset + 16).cast::<__m128i>()),
                )
            };

            let lo0 = _mm_and_si128(s0, mask);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask);
            let lo1 = _mm_and_si128(s1, mask);
            let hi1 = _mm_and_si128(_mm_srli_epi16::<4>(s1), mask);

            let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));
            let p1 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo1), _mm_shuffle_epi8(tbl_hi, hi1));

            let out0 = _mm_xor_si128(d0, p0);
            let out1 = _mm_xor_si128(d1, p1);

            // SAFETY: `offset + 32 <= len` keeps both 16-byte unaligned stores in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), out0);
                _mm_storeu_si128(dst_ptr.add(offset + 16).cast::<__m128i>(), out1);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned loads in bounds.
            let (s0, d0) = unsafe {
                (
                    _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(dst_ptr.add(offset).cast::<__m128i>()),
                )
            };
            let lo0 = _mm_and_si128(s0, mask);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask);
            let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));
            let out0 = _mm_xor_si128(d0, p0);
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned store in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), out0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_add_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }

    /// SSSE3 split-nibble `_mm_shuffle_epi8` multiply (2x16B + 16B + tail).
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn gf_mul_slice_ssse3(
        dst: &mut [u8],
        src: &[u8],
        lo: &[u8; 16],
        hi: &[u8; 16],
    ) {
        debug_assert_eq!(dst.len(), src.len());
        let len = dst.len();
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        let mut offset = 0usize;

        // SAFETY: `lo` and `hi` are 16-byte arrays, valid for 16-byte unaligned loads.
        let (tbl_lo, tbl_hi) = unsafe {
            (
                _mm_loadu_si128(lo.as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(hi.as_ptr().cast::<__m128i>()),
            )
        };
        let mask = _mm_set1_epi8(0x0F);

        while offset + 32 <= len {
            // SAFETY: `offset + 32 <= len` keeps both 16-byte unaligned loads in bounds.
            let (s0, s1) = unsafe {
                (
                    _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                    _mm_loadu_si128(src_ptr.add(offset + 16).cast::<__m128i>()),
                )
            };

            let lo0 = _mm_and_si128(s0, mask);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask);
            let lo1 = _mm_and_si128(s1, mask);
            let hi1 = _mm_and_si128(_mm_srli_epi16::<4>(s1), mask);

            let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));
            let p1 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo1), _mm_shuffle_epi8(tbl_hi, hi1));

            // SAFETY: `offset + 32 <= len` keeps both 16-byte unaligned stores in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), p0);
                _mm_storeu_si128(dst_ptr.add(offset + 16).cast::<__m128i>(), p1);
            }
            offset += 32;
        }

        if offset + 16 <= len {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned load in bounds.
            let s0 = unsafe { _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()) };
            let lo0 = _mm_and_si128(s0, mask);
            let hi0 = _mm_and_si128(_mm_srli_epi16::<4>(s0), mask);
            let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));
            // SAFETY: `offset + 16 <= len` keeps the 16-byte unaligned store in bounds.
            unsafe {
                _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), p0);
            }
            offset += 16;
        }

        if offset < len {
            gf_mul_slice_table_scalar(&mut dst[offset..], &src[offset..], lo, hi);
        }
    }
}
