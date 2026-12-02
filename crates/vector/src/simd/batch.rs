//! Multi-query FastScan32 SIMD batch kernel dispatch.

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "aarch64")]
use super::neon;
use super::{
    fastscan32_lut_blocks, scalar::fastscan32_lut_blocks_batch_scalar, validate_fastscan_luts,
};
use crate::fastscan::AlignedBlock32;

/// Scores a batch of `M` queries simultaneously against one `AlignedBlock32` slice.
pub fn fastscan32_lut_blocks_batch(
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    assert_eq!(
        luts.len(),
        out_u32.len(),
        "fastscan32_lut_blocks_batch count mismatch"
    );
    if luts.is_empty() {
        return;
    }
    if luts.len() == 1 {
        fastscan32_lut_blocks(packed_blocks, luts[0], &mut out_u32[0]);
        return;
    }
    let num_pairs = validate_fastscan_luts(luts[0].len(), "fastscan32_lut_blocks_batch");
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_lut_blocks_batch blocks mismatch"
    );
    for lut in &luts[1..] {
        assert_eq!(
            lut.len(),
            num_pairs * 2,
            "fastscan32_lut_blocks_batch lut mismatch"
        );
    }
    if num_pairs == 0 {
        for out in out_u32.iter_mut() {
            out.fill(0);
        }
        return;
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        let mut idx = 0usize;
        while idx + 4 <= luts.len() {
            let quad = [luts[idx], luts[idx + 1], luts[idx + 2], luts[idx + 3]];
            #[allow(unsafe_code)]
            // SAFETY: NEON verified; `quad` LUTs and `out_u32[idx..idx + 4]` lengths validated above.
            unsafe {
                neon::fastscan32_lut_blocks_batch4_neon(
                    packed_blocks,
                    quad,
                    &mut out_u32[idx..idx + 4],
                )
            };
            idx += 4;
        }
        while idx < luts.len() {
            #[allow(unsafe_code)]
            // SAFETY: NEON verified; `luts[idx]` length equals `num_pairs * 2`.
            unsafe {
                neon::fastscan32_lut_blocks_neon(packed_blocks, luts[idx], &mut out_u32[idx])
            };
            idx += 1;
        }
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if (std::arch::is_x86_feature_detected!("avx512f")
        && std::arch::is_x86_feature_detected!("avx512bw"))
        || std::arch::is_x86_feature_detected!("avx2")
    {
        for (lut, out) in luts.iter().zip(out_u32.iter_mut()) {
            fastscan32_lut_blocks(packed_blocks, lut, out);
        }
        return;
    }
    fastscan32_lut_blocks_batch_scalar(packed_blocks, luts, out_u32);
}
