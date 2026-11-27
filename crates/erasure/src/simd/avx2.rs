//! x86_64 AVX2, SSSE3, and SSE2 `GF(2^8)` XOR and split-nibble multiply kernels.

use std::arch::x86_64::{
    __m128i, __m256i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_shuffle_epi8,
    _mm_srli_epi16, _mm_storeu_si128, _mm_xor_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
    _mm256_loadu_si256, _mm256_set1_epi8, _mm256_shuffle_epi8, _mm256_srli_epi16,
    _mm256_storeu_si256, _mm256_xor_si256,
};

use super::scalar::{gf_mul_add_table_scalar, gf_mul_slice_table_scalar, xor_slices_scalar};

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
pub(super) unsafe fn gf_mul_slice_avx2(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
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
pub(super) unsafe fn gf_mul_add_ssse3(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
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
pub(super) unsafe fn gf_mul_slice_ssse3(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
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
