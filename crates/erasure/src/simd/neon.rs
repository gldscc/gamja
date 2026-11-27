//! AArch64 NEON `GF(2^8)` XOR and split-nibble multiply kernels.

use std::arch::aarch64::{
    vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
};

use super::scalar::{gf_mul_add_table_scalar, gf_mul_slice_table_scalar, xor_slices_scalar};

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
        let (s0, d0) = unsafe { (vld1q_u8(src_ptr.add(offset)), vld1q_u8(dst_ptr.add(offset))) };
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
