#![forbid(unsafe_code)]

use crate::{
    FastScanBlock32, QueryLut4,
    f16::{self, f16_to_f32, f32_to_f16},
    fastscan::{fastscan32_lut_blocks, fastscan64_lut_blocks},
    fwht::FwhtRotator,
    simd,
    tests::TestRng,
};

const LENGTHS: [usize; 18] = [
    0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 128, 384, 1024, 1536,
];

fn make_f16(rng: &mut TestRng, idx: usize) -> u16 {
    match idx % 7 {
        0 => 0x0000,
        1 => 0x8000,
        2 => (((rng.next_u64() & 1) as u16) << 15) | (((rng.next_u64() % 1023) as u16) + 1),
        3 => f32_to_f16(rng.next_f32_signed() * 0.01),
        _ => f32_to_f16(rng.next_f32_signed() * 4.0),
    }
}

#[test]
fn simd_f32_i8_binary_and_f16_exhaustive_parity() {
    let mut rng = TestRng::new(0x5037_5741_5645_0001);
    for &len in &LENGTHS {
        let a: Vec<f32> = (0..len)
            .map(|i| match i % 5 {
                0 => 0.0,
                1 => -0.0,
                2 => rng.next_f32_signed() * 1e-38,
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
        let l2_ref = simd::l2_squared_f32_scalar(&a, &b);
        assert!((simd::l2_squared_f32(&a, &b) - l2_ref).abs() <= 1e-4 * l2_ref.abs().max(1e-6));
        let dot_ref = simd::dot_f32_scalar(&a, &b);
        assert!((simd::dot_f32(&a, &b) - dot_ref).abs() <= 1e-4 * dot_ref.abs().max(1e-6));
        assert!(
            (simd::cosine_distance_f32(&a, &b) - simd::cosine_distance_f32_scalar(&a, &b)).abs()
                <= 1e-4
        );

        let ai: Vec<i8> = (0..len)
            .map(|i| match i % 6 {
                0 => i8::MIN,
                1 => i8::MAX,
                2 => 0,
                _ => rng.next_u64() as i8,
            })
            .collect();
        let bi: Vec<i8> = (0..len)
            .map(|i| match i % 6 {
                0 => i8::MIN,
                1 => i8::MAX,
                2 => 0,
                _ => rng.next_u64() as i8,
            })
            .collect();
        assert_eq!(simd::dot_i8(&ai, &bi), simd::dot_i8_scalar(&ai, &bi));

        let min_v = vec![i8::MIN; len];
        let max_v = vec![i8::MAX; len];
        let mix_a: Vec<i8> = (0..len)
            .map(|i| if i % 2 == 0 { i8::MIN } else { i8::MAX })
            .collect();
        let mix_b: Vec<i8> = (0..len)
            .map(|i| if i % 3 == 0 { i8::MIN } else { i8::MAX })
            .collect();
        for (x, y) in [
            (&min_v, &min_v),
            (&min_v, &max_v),
            (&max_v, &max_v),
            (&mix_a, &mix_b),
        ] {
            assert_eq!(simd::dot_i8(x, y), simd::dot_i8_scalar(x, y));
        }

        let blen = len.div_ceil(8);
        let au: Vec<u8> = (0..blen).map(|_| rng.next_u64() as u8).collect();
        let bu: Vec<u8> = (0..blen).map(|_| rng.next_u64() as u8).collect();
        assert_eq!(
            simd::hamming_binary(&au, &bu),
            simd::hamming_binary_scalar(&au, &bu)
        );

        let fa: Vec<u16> = (0..len).map(|i| make_f16(&mut rng, i)).collect();
        let fb: Vec<u16> = (0..len).map(|i| make_f16(&mut rng, i + 3)).collect();
        let d16 = simd::dot_f16_scalar(&fa, &fb);
        assert!((f16::dot_f16(&fa, &fb) - d16).abs() <= 1e-4 * d16.abs().max(1e-6));
        let l16 = simd::l2_squared_f16_scalar(&fa, &fb);
        assert!((f16::l2_squared_f16(&fa, &fb) - l16).abs() <= 1e-4 * l16.abs().max(1e-6));
        assert!(
            (f16::cosine_distance_f16(&fa, &fb) - simd::cosine_distance_f16_scalar(&fa, &fb)).abs()
                <= 1e-4
        );
    }

    // Edge cases: zero/opposite norms, i8 overflow, f16 denormals & signed zeros.
    let (zeros, unit, neg) = (vec![0.0f32; 37], vec![1.0f32; 37], vec![-1.0f32; 37]);
    assert_eq!(simd::cosine_distance_f32(&zeros, &unit), 1.0);
    assert_eq!(simd::cosine_distance_f32(&zeros, &zeros), 1.0);
    assert!(simd::cosine_distance_f32(&unit, &unit).abs() < 1e-6);
    assert!((simd::cosine_distance_f32(&unit, &neg) - 2.0).abs() < 1e-6);
    assert_eq!(simd::dot_i8(&[-128i8; 67], &[-128i8; 67]), 67 * 16384);

    let da: Vec<u16> = (0..37).map(|i| ((i as u16) % 100) + 1).collect();
    let db: Vec<u16> = (0..37)
        .map(|i| 0x8000 | (((i as u16) * 7 % 100) + 1))
        .collect();
    assert!(
        (simd::l2_squared_f16(&da, &db) - simd::l2_squared_f16_scalar(&da, &db)).abs() <= 1e-12
    );
    let (z16, o16) = (vec![0x8000u16; 33], vec![f32_to_f16(1.0); 33]);
    assert_eq!(
        (
            simd::cosine_distance_f16(&z16, &o16),
            simd::dot_f16(&z16, &o16)
        ),
        (1.0, 0.0)
    );
    assert!((f16_to_f32(o16[0]) - 1.0).abs() < 1e-6);
}

#[test]
fn simd_wave1_fastscan32_and_fastscan64_exhaustive_parity() {
    let mut rng = TestRng::new(0xFA57_5C64_CAFE_0003);
    let mut z32 = [1u32; 32];
    let mut z64 = [1u32; 64];
    simd::fastscan32_accumulate(&[], &[], &mut z32);
    simd::fastscan32_lut_blocks(&[], &[], &mut z32);
    simd::fastscan64_accumulate(&[], &[], &mut z64);
    simd::fastscan64_lut_blocks(&[], &[], &[], &mut z64);
    assert_eq!((z32, z64), ([0u32; 32], [0u32; 64]));

    for dim in [
        2usize, 4, 6, 8, 16, 30, 32, 64, 128, 256, 384, 512, 1024, 1536,
    ] {
        let pdim = if dim >= 32 {
            FwhtRotator::new(dim, FwhtRotator::default_seed()).padded_dim()
        } else {
            dim
        };
        for td in [dim, pdim] {
            let pairs = td / 2;
            let mut ba = FastScanBlock32::new(td).unwrap();
            let mut bb = FastScanBlock32::new(td).unwrap();
            let (mut f32_buf, mut f64_buf, mut pv) = (
                vec![0u8; pairs * 32],
                vec![0u8; pairs * 64],
                vec![0u8; pairs],
            );
            for lane in 0..32 {
                for (p, byte) in pv.iter_mut().enumerate() {
                    *byte = rng.next_u64() as u8;
                    f32_buf[p * 32 + lane] = *byte;
                    f64_buf[p * 64 + lane] = *byte;
                }
                ba.pack_vector(lane, &pv).unwrap();
                for (p, byte) in pv.iter_mut().enumerate() {
                    *byte = rng.next_u64() as u8;
                    f64_buf[p * 64 + 32 + lane] = *byte;
                }
                bb.pack_vector(lane, &pv).unwrap();
            }
            let rq: Vec<f32> = (0..td).map(|_| rng.next_f32_signed() * 3.0).collect();
            let qlut = QueryLut4::from_rotated_query(&rq).unwrap();

            let (mut o32b, mut o32f, mut o32r) = ([0xAAu32; 32], [0xBBu32; 32], [0xCCu32; 32]);
            fastscan32_lut_blocks(ba.as_blocks(), qlut.luts(), &mut o32b);
            simd::fastscan32_accumulate(&f32_buf, qlut.luts(), &mut o32f);
            simd::fastscan32_lut_blocks_scalar(ba.as_blocks(), qlut.luts(), &mut o32r);
            assert_eq!((o32b, o32f), (o32r, o32r));

            let (mut o64b, mut o64p, mut o64f, mut o64r) =
                ([0xDDu32; 64], [0xEEu32; 64], [0x99u32; 64], [0x77u32; 64]);
            fastscan64_lut_blocks(ba.as_blocks(), bb.as_blocks(), qlut.luts(), &mut o64b);
            FastScanBlock32::accumulate_pair(&ba, &bb, &qlut, &mut o64p);
            simd::fastscan64_accumulate(&f64_buf, qlut.luts(), &mut o64f);
            simd::fastscan64_lut_blocks_scalar(
                ba.as_blocks(),
                bb.as_blocks(),
                qlut.luts(),
                &mut o64r,
            );
            assert_eq!((o64b, o64p, o64f), (o64r, o64r, o64r));
        }
    }
}

#[test]
fn simd_fastscan32_batch_parity_across_backends_and_odd_pair_tails() {
    let mut rng = TestRng::new(0xFA57_BA7C_1424_0001);
    let backends = simd::FastScan32Backend::available_for_current_cpu();
    assert!(!backends.is_empty());

    // Empty batch is a no-op.
    simd::fastscan32_lut_blocks_batch(&[], &[], &mut []);

    // Zero-pair blocks zero all outputs regardless of sentinel values or batch size.
    for batch_size in [1usize, 2, 4, 5] {
        let empty_luts: Vec<&[[u8; 16]]> = vec![&[]; batch_size];
        let mut out = vec![[0xDEAD_BEEFu32; 32]; batch_size];
        simd::fastscan32_lut_blocks_batch(&[], &empty_luts, &mut out);
        assert_eq!(out, vec![[0u32; 32]; batch_size]);

        for &backend in &backends {
            let mut backend_out = vec![[0xCAFE_BABEu32; 32]; batch_size];
            simd::fastscan32_lut_blocks_batch_with_backend(
                backend,
                &[],
                &empty_luts,
                &mut backend_out,
            );
            assert_eq!(backend_out, vec![[0u32; 32]; batch_size]);
        }
    }

    // Dimensions cover odd pair counts (1, 3, 5, 7, 15, 257 pairs) and even pair counts
    // (2, 4, 16, 128, 256 pairs), exercising inner accumulator flushes and odd pair tails.
    for dim in [2usize, 4, 6, 8, 10, 14, 30, 32, 256, 512, 514] {
        let pairs = dim / 2;
        let mut block = FastScanBlock32::new(dim).unwrap();
        let mut packed_vec = vec![0u8; pairs];
        for lane in 0..32 {
            for byte in &mut packed_vec {
                *byte = rng.next_u64() as u8;
            }
            block.pack_vector(lane, &packed_vec).unwrap();
        }

        let max_batch = 9usize;
        let query_luts: Vec<QueryLut4> = (0..max_batch)
            .map(|_| {
                let rq: Vec<f32> = (0..dim).map(|_| rng.next_f32_signed() * 3.0).collect();
                QueryLut4::from_rotated_query(&rq).unwrap()
            })
            .collect();
        let all_lut_slices: Vec<&[[u8; 16]]> = query_luts.iter().map(|q| q.luts()).collect();

        for batch_size in [1usize, 2, 3, 4, 5, 7, 8, 9] {
            let luts = &all_lut_slices[..batch_size];

            let mut expected_batch = vec![[0xAAu32; 32]; batch_size];
            simd::fastscan32_lut_blocks_batch_scalar(block.as_blocks(), luts, &mut expected_batch);

            let mut actual_batch = vec![[0xBBu32; 32]; batch_size];
            simd::fastscan32_lut_blocks_batch(block.as_blocks(), luts, &mut actual_batch);
            assert_eq!(
                actual_batch, expected_batch,
                "public batch mismatch for dim={dim}, batch_size={batch_size}"
            );

            for (q, lut) in luts.iter().enumerate() {
                let mut single_out = [0xCCu32; 32];
                fastscan32_lut_blocks(block.as_blocks(), lut, &mut single_out);
                assert_eq!(
                    single_out, expected_batch[q],
                    "single vs batch mismatch for dim={dim}, batch_size={batch_size}, q={q}"
                );
            }

            for &backend in &backends {
                let mut backend_batch = vec![[0xDDu32; 32]; batch_size];
                simd::fastscan32_lut_blocks_batch_with_backend(
                    backend,
                    block.as_blocks(),
                    luts,
                    &mut backend_batch,
                );
                assert_eq!(
                    backend_batch, expected_batch,
                    "backend={backend:?} batch mismatch for dim={dim}, batch_size={batch_size}"
                );

                for (q, lut) in luts.iter().enumerate() {
                    let mut backend_single = [0xEEu32; 32];
                    simd::fastscan32_lut_blocks_with_backend(
                        backend,
                        block.as_blocks(),
                        lut,
                        &mut backend_single,
                    );
                    assert_eq!(
                        backend_single, expected_batch[q],
                        "backend={backend:?} single mismatch for dim={dim}, q={q}"
                    );
                }
            }
        }
    }
}

#[test]
#[should_panic(expected = "fastscan32_lut_blocks_batch count mismatch")]
fn simd_fastscan32_batch_panics_on_output_count_mismatch() {
    let lut = [[0u8; 16]; 2];
    let mut out = [[0u32; 32]; 1];
    simd::fastscan32_lut_blocks_batch(&[], &[&lut, &lut], &mut out);
}

#[test]
#[should_panic(expected = "even number of LUT dimensions")]
fn simd_fastscan32_batch_panics_on_odd_lut_dimensions() {
    let odd_lut = [[0u8; 16]; 3];
    let mut out = [[0u32; 32]; 2];
    simd::fastscan32_lut_blocks_batch(&[], &[&odd_lut, &odd_lut], &mut out);
}

#[test]
#[should_panic(expected = "fastscan32_lut_blocks_batch blocks mismatch")]
fn simd_fastscan32_batch_panics_on_blocks_length_mismatch() {
    let lut = [[0u8; 16]; 2];
    let mut out = [[0u32; 32]; 2];
    simd::fastscan32_lut_blocks_batch(&[], &[&lut, &lut], &mut out);
}

#[test]
#[should_panic(expected = "fastscan32_lut_blocks_batch lut mismatch")]
fn simd_fastscan32_batch_panics_on_query_lut_length_mismatch() {
    let block = FastScanBlock32::new(2).unwrap();
    let lut_ok = [[0u8; 16]; 2];
    let lut_bad = [[0u8; 16]; 4];
    let mut out = [[0u32; 32]; 2];
    simd::fastscan32_lut_blocks_batch(block.as_blocks(), &[&lut_ok, &lut_bad], &mut out);
}
