#![forbid(unsafe_code)]

use super::{
    gf_mul_add, gf_mul_slice,
    scalar::{gf_mul_add_scalar, gf_mul_slice_scalar, xor_slices_scalar},
    xor_slices,
};

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    if state == 0 {
        state = 0xD1B5_4A32_D192_ED03;
    }
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let bytes = val.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[test]
fn simd_matches_scalar_all_256_coeffs_and_boundaries() {
    let boundary_lengths = [
        0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 127, 128, 129, 255, 257, 1025,
        4127,
    ];
    let src_backing = deterministic_bytes(0xCAFE_BABE, 4127 + 16);
    let dst_backing = deterministic_bytes(0xDEAD_BEEF, 4127 + 16);

    for &len in &boundary_lengths {
        // Deliberately test unaligned +3/+5 slice offsets.
        let src = &src_backing[3..3 + len];
        let init_dst = &dst_backing[5..5 + len];

        let mut xor_simd = init_dst.to_vec();
        let mut xor_scalar = init_dst.to_vec();
        xor_slices(&mut xor_simd, src);
        xor_slices_scalar(&mut xor_scalar, src);
        assert_eq!(xor_simd, xor_scalar, "xor_slices mismatch len={len}");

        for coeff in 0u8..=255 {
            let mut dst_simd = init_dst.to_vec();
            let mut dst_scalar = init_dst.to_vec();
            gf_mul_add(&mut dst_simd, src, coeff);
            gf_mul_add_scalar(&mut dst_scalar, src, coeff);
            assert_eq!(
                dst_simd, dst_scalar,
                "gf_mul_add mismatch len={len} coeff={coeff}"
            );

            let mut dst_simd = init_dst.to_vec();
            let mut dst_scalar = init_dst.to_vec();
            gf_mul_slice(&mut dst_simd, src, coeff);
            gf_mul_slice_scalar(&mut dst_scalar, src, coeff);
            assert_eq!(
                dst_simd, dst_scalar,
                "gf_mul_slice mismatch len={len} coeff={coeff}"
            );
        }
    }
}
