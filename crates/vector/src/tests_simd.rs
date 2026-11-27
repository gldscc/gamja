#![forbid(unsafe_code)]

use crate::{
    FastScanBlock32, QueryLut4,
    f16::{self, f16_to_f32, f32_to_f16},
    fastscan::{fastscan32_lut_blocks, fastscan64_lut_blocks},
    fwht::FwhtRotator,
    simd,
};

struct ParityRng(u64);

impl ParityRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f32_signed(&mut self) -> f32 {
        let u = ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        u * 2.0 - 1.0
    }
}

const PARITY_LENGTHS: [usize; 18] = [
    0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 128, 384, 1024, 1536,
];

fn make_f16_sample(rng: &mut ParityRng, idx: usize) -> u16 {
    match idx % 7 {
        0 => 0x0000, // +0.0
        1 => 0x8000, // -0.0
        2 => {
            // Positive or negative subnormal (1..=1023)
            let mant = ((rng.next_u64() % 1023) as u16) + 1;
            let sign = if (rng.next_u64() & 1) == 0 { 0 } else { 0x8000 };
            sign | mant
        }
        3 => f32_to_f16(rng.next_f32_signed() * 0.01),
        _ => f32_to_f16(rng.next_f32_signed() * 4.0),
    }
}

#[test]
fn simd_wave1_f32_and_i8_exhaustive_parity() {
    let mut rng = ParityRng::new(0x5037_5741_5645_0001);

    for &len in &PARITY_LENGTHS {
        let a: Vec<f32> = (0..len)
            .map(|i| match i % 5 {
                0 => 0.0,
                1 => -0.0,
                2 => rng.next_f32_signed() * 1e-38, // f32 subnormal / tiny
                _ => rng.next_f32_signed() * 4.0,
            })
            .collect();
        let b: Vec<f32> = (0..len)
            .map(|i| match i % 5 {
                0 => 0.0,
                1 => rng.next_f32_signed() * 1e-38,
                _ => rng.next_f32_signed() * 4.0,
            })
            .collect();

        let l2_simd = simd::l2_squared_f32(&a, &b);
        let l2_ref = simd::l2_squared_f32_scalar(&a, &b);
        assert!(
            (l2_simd - l2_ref).abs() <= 1e-4 * l2_ref.abs().max(1e-6),
            "l2_f32 mismatch len={len}: simd={l2_simd} ref={l2_ref}"
        );

        let dot_simd = simd::dot_f32(&a, &b);
        let dot_ref = simd::dot_f32_scalar(&a, &b);
        assert!(
            (dot_simd - dot_ref).abs() <= 1e-4 * dot_ref.abs().max(1e-6),
            "dot_f32 mismatch len={len}: simd={dot_simd} ref={dot_ref}"
        );

        let cos_simd = simd::cosine_distance_f32(&a, &b);
        let cos_ref = simd::cosine_distance_f32_scalar(&a, &b);
        assert!(
            (cos_simd - cos_ref).abs() <= 1e-4,
            "cosine_f32 mismatch len={len}: simd={cos_simd} ref={cos_ref}"
        );

        let ai: Vec<i8> = (0..len)
            .map(|i| match i % 6 {
                0 => i8::MIN,
                1 => i8::MAX,
                2 => 0,
                _ => (rng.next_u64() & 0xFF) as i8,
            })
            .collect();
        let bi: Vec<i8> = (0..len)
            .map(|i| match i % 6 {
                0 => i8::MIN,
                1 => i8::MAX,
                2 => 0,
                _ => (rng.next_u64() & 0xFF) as i8,
            })
            .collect();
        assert_eq!(
            simd::dot_i8(&ai, &bi),
            simd::dot_i8_scalar(&ai, &bi),
            "dot_i8 mismatch len={len}"
        );
    }
}

#[test]
fn simd_wave1_i8_extreme_overflow_boundaries() {
    for &len in &PARITY_LENGTHS {
        let min_v = vec![i8::MIN; len];
        let max_v = vec![i8::MAX; len];
        let mixed_a: Vec<i8> = (0..len)
            .map(|i| if i % 2 == 0 { i8::MIN } else { i8::MAX })
            .collect();
        let mixed_b: Vec<i8> = (0..len)
            .map(|i| if i % 3 == 0 { i8::MIN } else { i8::MAX })
            .collect();

        assert_eq!(
            simd::dot_i8(&min_v, &min_v),
            simd::dot_i8_scalar(&min_v, &min_v)
        );
        assert_eq!(
            simd::dot_i8(&min_v, &max_v),
            simd::dot_i8_scalar(&min_v, &max_v)
        );
        assert_eq!(
            simd::dot_i8(&max_v, &max_v),
            simd::dot_i8_scalar(&max_v, &max_v)
        );
        assert_eq!(
            simd::dot_i8(&mixed_a, &mixed_b),
            simd::dot_i8_scalar(&mixed_a, &mixed_b)
        );
    }
}

#[test]
fn simd_wave1_f16_exhaustive_parity() {
    let mut rng = ParityRng::new(0x0F16_5741_5645_0002);

    for &len in &PARITY_LENGTHS {
        let a: Vec<u16> = (0..len).map(|i| make_f16_sample(&mut rng, i)).collect();
        let b: Vec<u16> = (0..len).map(|i| make_f16_sample(&mut rng, i + 3)).collect();

        let dot_simd = f16::dot_f16(&a, &b);
        let dot_ref = simd::dot_f16_scalar(&a, &b);
        assert!(
            (dot_simd - dot_ref).abs() <= 1e-4 * dot_ref.abs().max(1e-6),
            "dot_f16 mismatch len={len}: simd={dot_simd} ref={dot_ref}"
        );

        let l2_simd = f16::l2_squared_f16(&a, &b);
        let l2_ref = simd::l2_squared_f16_scalar(&a, &b);
        assert!(
            (l2_simd - l2_ref).abs() <= 1e-4 * l2_ref.abs().max(1e-6),
            "l2_f16 mismatch len={len}: simd={l2_simd} ref={l2_ref}"
        );

        let cos_simd = f16::cosine_distance_f16(&a, &b);
        let cos_ref = simd::cosine_distance_f16_scalar(&a, &b);
        assert!(
            (cos_simd - cos_ref).abs() <= 1e-4,
            "cosine_f16 mismatch len={len}: simd={cos_simd} ref={cos_ref}"
        );
    }

    // Pure denormal + signed-zero slices across non-multiple lengths.
    let denorm_a: Vec<u16> = (0..37).map(|i| ((i as u16) % 100) + 1).collect();
    let denorm_b: Vec<u16> = (0..37)
        .map(|i| 0x8000 | (((i as u16) * 7 % 100) + 1))
        .collect();
    let l2_den = simd::l2_squared_f16(&denorm_a, &denorm_b);
    let l2_den_ref = simd::l2_squared_f16_scalar(&denorm_a, &denorm_b);
    assert!((l2_den - l2_den_ref).abs() <= 1e-12);

    let zeros = vec![0x8000u16; 33];
    let ones = vec![f32_to_f16(1.0); 33];
    assert_eq!(simd::cosine_distance_f16(&zeros, &ones), 1.0);
    assert_eq!(simd::dot_f16(&zeros, &ones), 0.0);
    assert!((f16_to_f32(ones[0]) - 1.0).abs() < 1e-6);
}

#[test]
fn simd_wave1_fastscan32_and_fastscan64_exhaustive_parity() {
    let mut rng = ParityRng::new(0xFA57_5C64_CAFE_0003);
    // Even dimensions covering odd & even pair counts plus >128 pairs (u16 flush boundary).
    let dims = [
        0usize, 2, 4, 6, 8, 16, 30, 32, 64, 128, 256, 384, 512, 1024, 1536,
    ];

    for &dim in &dims {
        if dim == 0 {
            let mut out32 = [1u32; 32];
            let mut out64 = [1u32; 64];
            simd::fastscan32_accumulate(&[], &[], &mut out32);
            simd::fastscan32_lut_blocks(&[], &[], &mut out32);
            simd::fastscan64_accumulate(&[], &[], &mut out64);
            simd::fastscan64_lut_blocks(&[], &[], &[], &mut out64);
            assert_eq!(out32, [0u32; 32]);
            assert_eq!(out64, [0u32; 64]);
            continue;
        }

        let padded_dim = if dim >= 32 {
            FwhtRotator::new(dim, FwhtRotator::default_seed()).padded_dim()
        } else {
            dim
        };

        for test_dim in [dim, padded_dim] {
            let num_pairs = test_dim / 2;
            let mut block_a = FastScanBlock32::new(test_dim).unwrap();
            let mut block_b = FastScanBlock32::new(test_dim).unwrap();
            let mut flat32 = vec![0u8; num_pairs * 32];
            let mut flat64 = vec![0u8; num_pairs * 64];

            let mut per_vec = vec![0u8; num_pairs];
            for lane in 0..32 {
                for (p, byte) in per_vec.iter_mut().enumerate() {
                    *byte = (rng.next_u64() & 0xFF) as u8;
                    flat32[p * 32 + lane] = *byte;
                    flat64[p * 64 + lane] = *byte;
                }
                block_a.pack_vector(lane, &per_vec).unwrap();

                for (p, byte) in per_vec.iter_mut().enumerate() {
                    *byte = (rng.next_u64() & 0xFF) as u8;
                    flat64[p * 64 + 32 + lane] = *byte;
                }
                block_b.pack_vector(lane, &per_vec).unwrap();
            }

            let rotated_query: Vec<f32> =
                (0..test_dim).map(|_| rng.next_f32_signed() * 3.0).collect();
            let qlut = QueryLut4::from_rotated_query(&rotated_query).unwrap();

            let mut out32_blocks = [0xAAAA_AAAAu32; 32];
            let mut out32_flat = [0xBBBB_BBBBu32; 32];
            let mut out32_ref = [0xCCCC_CCCCu32; 32];
            fastscan32_lut_blocks(block_a.as_blocks(), qlut.luts(), &mut out32_blocks);
            simd::fastscan32_accumulate(&flat32, qlut.luts(), &mut out32_flat);
            simd::fastscan32_lut_blocks_scalar(block_a.as_blocks(), qlut.luts(), &mut out32_ref);
            assert_eq!(
                out32_blocks, out32_ref,
                "fastscan32 blocks mismatch dim={test_dim}"
            );
            assert_eq!(
                out32_flat, out32_ref,
                "fastscan32 flat mismatch dim={test_dim}"
            );

            let mut out64_blocks = [0xDDDD_DDDDu32; 64];
            let mut out64_pair = [0xEEEE_EEEEu32; 64];
            let mut out64_flat = [0x9999_9999u32; 64];
            let mut out64_ref = [0x7777_7777u32; 64];
            fastscan64_lut_blocks(
                block_a.as_blocks(),
                block_b.as_blocks(),
                qlut.luts(),
                &mut out64_blocks,
            );
            FastScanBlock32::accumulate_pair(&block_a, &block_b, &qlut, &mut out64_pair);
            simd::fastscan64_accumulate(&flat64, qlut.luts(), &mut out64_flat);
            simd::fastscan64_lut_blocks_scalar(
                block_a.as_blocks(),
                block_b.as_blocks(),
                qlut.luts(),
                &mut out64_ref,
            );
            assert_eq!(
                out64_blocks, out64_ref,
                "fastscan64 blocks mismatch dim={test_dim}"
            );
            assert_eq!(
                out64_pair, out64_ref,
                "fastscan64 pair mismatch dim={test_dim}"
            );
            assert_eq!(
                out64_flat, out64_ref,
                "fastscan64 flat mismatch dim={test_dim}"
            );
        }
    }
}
