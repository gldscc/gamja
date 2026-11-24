#![forbid(unsafe_code)]

use crate::{
    ChunkId, ErasureCodec, Error, LocalReconstructionCode, ReedSolomon, STRIPE_CHUNK_BYTES,
    ShardHasher, encode_verified,
    galois::{
        GF_EXP, GF_INV, GF_LOG, PRIMITIVE_POLY, gf_add, gf_div, gf_inv, gf_mul, gf_mul_table,
        gf_pow, invert_square, mat_mul, select_and_invert_rows,
    },
    reconstruct_verified, simd,
};

/// Deterministic pseudo-random byte generator (xorshift64*) for reproducible tests.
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

/// Reference carryless Russian-peasant multiplication mod `0x11D`.
fn gf_mul_reference(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (PRIMITIVE_POLY & 0xFF) as u8;
        }
        b >>= 1;
    }
    acc
}

fn encode_all_shards<C: ErasureCodec>(codec: &C, shard_len: usize, seed: u64) -> Vec<Vec<u8>> {
    let k = codec.data_shards();
    let p = codec.parity_shards();
    let data: Vec<Vec<u8>> = (0..k)
        .map(|i| deterministic_bytes(seed.wrapping_add(i as u64 + 1), shard_len))
        .collect();
    let mut parity: Vec<Vec<u8>> = (0..p).map(|_| vec![0u8; shard_len]).collect();
    codec.encode(&data, &mut parity).expect("encode succeeds");
    let mut all = data;
    all.extend(parity);
    all
}

// ---------------------------------------------------------------------------
// 1. Galois Field GF(2^8) tests
// ---------------------------------------------------------------------------

#[test]
fn galois_tables_and_arithmetic_exhaustive() {
    assert_eq!(GF_EXP[0], 1);
    assert_eq!(GF_EXP[255], 1);
    assert_eq!(GF_EXP[510], 1);
    assert_eq!(GF_EXP[511], 2);
    assert_eq!(gf_inv(0), None);
    assert_eq!(GF_INV[0], 0);

    // Every non-zero element appears exactly once in GF_EXP[0..255].
    let mut seen = [false; 256];
    for i in 0..255 {
        let val = GF_EXP[i];
        assert_ne!(val, 0);
        assert!(!seen[val as usize], "duplicate GF_EXP entry at {i}");
        seen[val as usize] = true;
        assert_eq!(GF_EXP[i + 255], val);
        assert_eq!(GF_LOG[val as usize], i as u8);
    }

    // All 65,536 pairs match shift-and-XOR reference multiplication.
    for a in 0u8..=255 {
        let (lo, hi) = gf_mul_table(a);
        if a != 0 {
            let inv = gf_inv(a).expect("non-zero has inverse");
            assert_eq!(inv, GF_INV[a as usize]);
            assert_eq!(gf_mul(a, inv), 1);
            assert_eq!(gf_div(a, a), Some(1));
        } else {
            assert_eq!(gf_div(1, 0), None);
        }
        assert_eq!(gf_pow(a, 0), 1);
        assert_eq!(gf_pow(a, 1), a);
        assert_eq!(gf_pow(a, 2), gf_mul(a, a));

        for b in 0u8..=255 {
            assert_eq!(gf_add(a, b), a ^ b);
            let expected = gf_mul_reference(a, b);
            assert_eq!(gf_mul(a, b), expected);
            let nibble = lo[(b & 0x0F) as usize] ^ hi[(b >> 4) as usize];
            assert_eq!(nibble, expected);
        }
    }
}

#[test]
fn galois_matrix_inversion_and_rank_selector() {
    // 3x3 Vandermonde over GF(2^8) is invertible.
    let a = vec![
        1, 1, 1, GF_EXP[1], GF_EXP[2], GF_EXP[3], GF_EXP[2], GF_EXP[4], GF_EXP[6],
    ];
    let inv = invert_square(&a, 3).expect("Vandermonde must be invertible");
    let prod = mat_mul(&a, 3, 3, &inv, 3);
    assert_eq!(prod, vec![1, 0, 0, 0, 1, 0, 0, 0, 1]);

    // Singular matrix (row 2 = row 0 ^ row 1) returns None.
    let singular = vec![1, 2, 3, 4, 5, 6, 1 ^ 4, 2 ^ 5, 3 ^ 6];
    assert_eq!(invert_square(&singular, 3), None);

    // Rank selector skips dependent row 1 (== 0) and row 2 (== row 0) to pick [0, 3].
    let rows = vec![
        vec![1, 1],
        vec![0, 0],
        vec![3, 3],
        vec![GF_EXP[1], GF_EXP[2]],
    ];
    let (selected, selected_inv) = select_and_invert_rows(&rows, 2).expect("rows span rank 2");
    assert_eq!(selected, vec![0, 3]);
    let sub = [rows[0].as_slice(), rows[3].as_slice()].concat();
    assert_eq!(mat_mul(&sub, 2, 2, &selected_inv, 2), vec![1, 0, 0, 1]);

    // Rank-deficient rows fail closed.
    let deficient = vec![vec![1, 1], vec![0, 0], vec![5, 5]];
    assert_eq!(select_and_invert_rows(&deficient, 2), None);
}

// ---------------------------------------------------------------------------
// 2. Bit-for-bit SIMD vs Scalar tests (0..=4127 + all 256 coeffs + misalignment)
// ---------------------------------------------------------------------------

#[test]
fn simd_matches_scalar_all_lengths_0_to_4127() {
    let max_len = 4127;
    // Extra padding bytes so we can test unaligned starting offsets (0..16).
    let base_src = deterministic_bytes(0x1111_2222, max_len + 16);
    let base_dst = deterministic_bytes(0x3333_4444, max_len + 16);

    for len in 0..=max_len {
        let align_off = len % 16;
        let src = &base_src[align_off..align_off + len];
        let init_dst = &base_dst[align_off..align_off + len];
        let coeff = (len % 256) as u8;

        // xor_slices
        let mut dst_simd = init_dst.to_vec();
        let mut dst_scalar = init_dst.to_vec();
        simd::xor_slices(&mut dst_simd, src);
        simd::xor_slices_scalar(&mut dst_scalar, src);
        assert_eq!(dst_simd, dst_scalar, "xor_slices mismatch at len={len}");

        // gf_mul_add
        let mut dst_simd = init_dst.to_vec();
        let mut dst_scalar = init_dst.to_vec();
        simd::gf_mul_add(&mut dst_simd, src, coeff);
        simd::gf_mul_add_scalar(&mut dst_scalar, src, coeff);
        assert_eq!(
            dst_simd, dst_scalar,
            "gf_mul_add mismatch at len={len}, coeff={coeff}"
        );

        // gf_mul_slice
        let mut dst_simd = init_dst.to_vec();
        let mut dst_scalar = init_dst.to_vec();
        simd::gf_mul_slice(&mut dst_simd, src, coeff);
        simd::gf_mul_slice_scalar(&mut dst_scalar, src, coeff);
        assert_eq!(
            dst_simd, dst_scalar,
            "gf_mul_slice mismatch at len={len}, coeff={coeff}"
        );
    }
}

#[test]
fn simd_matches_scalar_all_256_coeffs_and_boundaries() {
    let boundary_lengths = [
        0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 127, 128, 129, 255, 257, 1025,
        4127,
    ];
    let src_backing = deterministic_bytes(0xCAFE_BABE, 4127 + 7);
    let dst_backing = deterministic_bytes(0xDEAD_BEEF, 4127 + 7);

    for &len in &boundary_lengths {
        // Deliberately test unaligned +3/+5 slice offsets.
        let src = &src_backing[3..3 + len];
        let init_dst = &dst_backing[5..5 + len];

        for coeff in 0u8..=255 {
            let mut dst_simd = init_dst.to_vec();
            let mut dst_scalar = init_dst.to_vec();
            simd::gf_mul_add(&mut dst_simd, src, coeff);
            simd::gf_mul_add_scalar(&mut dst_scalar, src, coeff);
            assert_eq!(
                dst_simd, dst_scalar,
                "gf_mul_add mismatch len={len} coeff={coeff}"
            );

            let mut dst_simd = init_dst.to_vec();
            let mut dst_scalar = init_dst.to_vec();
            simd::gf_mul_slice(&mut dst_simd, src, coeff);
            simd::gf_mul_slice_scalar(&mut dst_scalar, src, coeff);
            assert_eq!(
                dst_simd, dst_scalar,
                "gf_mul_slice mismatch len={len} coeff={coeff}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Reed-Solomon RS(k, m) tests
// ---------------------------------------------------------------------------

#[test]
fn rs_parameter_validation_and_cauchy_xor_row0() {
    assert!(matches!(
        ReedSolomon::new(0, 1),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReedSolomon::new(1, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReedSolomon::new(255, 1),
        Err(Error::InvalidArgument(_))
    ));
    assert!(ReedSolomon::new(254, 1).is_ok());

    for (k, m) in [(2, 1), (4, 2), (10, 4)] {
        let rs = ReedSolomon::new(k, m).expect("valid RS params");
        assert!(
            rs.parity_row(0).iter().all(|&c| c == 1),
            "RS({k}, {m}) parity row 0 must be all 1s for pure-XOR fast path"
        );
    }
}

fn verify_rs_combinations(k: usize, m: usize, shard_len: usize) {
    let rs = ReedSolomon::new(k, m).expect("valid RS");
    let total = rs.total_shards();
    let original = encode_all_shards(&rs, shard_len, (k as u64) * 100 + m as u64);

    // Exhaustively test all 1..=m loss combinations.
    fn dfs(
        rs: &ReedSolomon,
        original: &[Vec<u8>],
        start: usize,
        target_missing: usize,
        missing: &mut Vec<usize>,
        count: &mut usize,
    ) {
        if missing.len() == target_missing {
            let total = rs.total_shards();
            let mut present = vec![true; total];
            let mut shards = original.to_vec();
            for &idx in missing.iter() {
                present[idx] = false;
                shards[idx].fill(0xAA);
            }

            let plan = rs.plan_reconstruct(&present).expect("plan must succeed");
            if missing.len() == 1 && missing[0] < rs.data_shards() {
                assert!(
                    plan.is_pure_xor(),
                    "single data shard loss ({}) must run on pure-XOR fast path",
                    missing[0]
                );
            }
            rs.reconstruct_with_plan(&plan, &mut shards)
                .expect("reconstruct must succeed");
            assert_eq!(
                shards,
                original,
                "RS({}, {}) mismatch for missing={missing:?}",
                rs.data_shards(),
                rs.parity_shards()
            );
            *count += 1;
            return;
        }

        let remaining_needed = target_missing - missing.len();
        for idx in start..=(rs.total_shards() - remaining_needed) {
            missing.push(idx);
            dfs(rs, original, idx + 1, target_missing, missing, count);
            missing.pop();
        }
    }

    let mut total_tested = 0usize;
    let mut missing = Vec::new();
    for num_missing in 1..=m {
        dfs(
            &rs,
            &original,
            0,
            num_missing,
            &mut missing,
            &mut total_tested,
        );
    }
    assert!(total_tested > 0);

    // Fail-closed on (m + 1) erasures.
    let mut present = vec![true; total];
    for item in present.iter_mut().take(m + 1) {
        *item = false;
    }
    let mut shards = original.clone();
    assert!(matches!(
        rs.reconstruct(&mut shards, &present),
        Err(Error::Corruption(_))
    ));

    // Also test (m + 1) missing from the tail (parities + data).
    let mut present_tail = vec![true; total];
    for item in present_tail.iter_mut().skip(total - (m + 1)) {
        *item = false;
    }
    assert!(matches!(
        rs.plan_reconstruct(&present_tail),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn rs_2_1_pure_xor_and_fail_closed() {
    verify_rs_combinations(2, 1, 1029);

    let rs = ReedSolomon::new(2, 1).unwrap();
    // Single parity loss also runs pure XOR.
    let plan_p0 = rs.plan_reconstruct(&[true, true, false]).unwrap();
    assert!(plan_p0.is_pure_xor());
    // Single data loss runs pure XOR.
    let plan_d0 = rs.plan_reconstruct(&[false, true, true]).unwrap();
    assert!(plan_d0.is_pure_xor());
}

#[test]
fn rs_4_2_all_loss_patterns_and_fail_closed() {
    verify_rs_combinations(4, 2, 1537);
}

#[test]
fn rs_10_4_all_1470_loss_patterns_and_fail_closed() {
    // Use 257 bytes (unaligned tail + multi-SIMD blocks) so all 1,470 patterns run quickly.
    verify_rs_combinations(10, 4, 257);
}

#[test]
fn rs_empty_and_multi_stripe_chunk_lengths() {
    let rs = ReedSolomon::new(4, 2).unwrap();

    // Length 0.
    let mut zero_shards = encode_all_shards(&rs, 0, 1);
    rs.reconstruct(&mut zero_shards, &[false, true, true, false, true, true])
        .unwrap();
    assert!(zero_shards.iter().all(Vec::is_empty));

    // Length spanning > STRIPE_CHUNK_BYTES (64 KiB + 313 bytes).
    let big_len = STRIPE_CHUNK_BYTES + 313;
    let original = encode_all_shards(&rs, big_len, 42);
    let mut shards = original.clone();
    shards[1].fill(0);
    shards[4].fill(0);
    rs.reconstruct(&mut shards, &[true, false, true, true, false, true])
        .unwrap();
    assert_eq!(shards, original);
}

// ---------------------------------------------------------------------------
// 4. Local Reconstruction Codes LRC(12, 2, 2) tests (ALL 696 combinations!)
// ---------------------------------------------------------------------------

#[test]
fn lrc_parameter_validation() {
    assert!(matches!(
        LocalReconstructionCode::new(0, 2, 2),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        LocalReconstructionCode::new(12, 0, 2),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        LocalReconstructionCode::new(12, 2, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        LocalReconstructionCode::new(11, 2, 2),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        LocalReconstructionCode::new(252, 2, 2),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn lrc_12_2_2_all_696_one_two_three_shard_erasures() {
    let lrc = LocalReconstructionCode::new(12, 2, 2).expect("valid LRC(12, 2, 2)");
    let total = lrc.total_shards();
    assert_eq!(total, 16);

    let shard_len = 271; // Unaligned length covering NEON/AVX2 loops + tail.
    let original = encode_all_shards(&lrc, shard_len, 0x12_02_02);
    let mut tested = 0usize;

    // 1-shard erasures: C(16, 1) = 16
    for i in 0..total {
        let mut present = vec![true; total];
        present[i] = false;
        let mut shards = original.clone();
        shards[i].fill(0xCC);
        lrc.reconstruct(&mut shards, &present)
            .unwrap_or_else(|e| panic!("1-shard erasure [{i}] failed: {e}"));
        assert_eq!(shards, original, "mismatch for 1-shard erasure [{i}]");
        tested += 1;
    }

    // 2-shard erasures: C(16, 2) = 120
    for i in 0..total {
        for j in (i + 1)..total {
            let mut present = vec![true; total];
            present[i] = false;
            present[j] = false;
            let mut shards = original.clone();
            shards[i].fill(0xCC);
            shards[j].fill(0xCC);
            lrc.reconstruct(&mut shards, &present)
                .unwrap_or_else(|e| panic!("2-shard erasure [{i}, {j}] failed: {e}"));
            assert_eq!(shards, original, "mismatch for 2-shard erasure [{i}, {j}]");
            tested += 1;
        }
    }

    // 3-shard erasures: C(16, 3) = 560
    for i in 0..total {
        for j in (i + 1)..total {
            for k in (j + 1)..total {
                let mut present = vec![true; total];
                present[i] = false;
                present[j] = false;
                present[k] = false;
                let mut shards = original.clone();
                shards[i].fill(0xCC);
                shards[j].fill(0xCC);
                shards[k].fill(0xCC);
                lrc.reconstruct(&mut shards, &present)
                    .unwrap_or_else(|e| panic!("3-shard erasure [{i}, {j}, {k}] failed: {e}"));
                assert_eq!(
                    shards, original,
                    "mismatch for 3-shard erasure [{i}, {j}, {k}]"
                );
                tested += 1;
            }
        }
    }

    assert_eq!(tested, 16 + 120 + 560);
    assert_eq!(tested, 696);
}

#[test]
fn lrc_12_2_2_single_shard_reads_only_6_local_shards() {
    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let shard_len = 2051;
    let original = encode_all_shards(&lrc, shard_len, 0x7777);
    let hashes: Vec<ChunkId> = original.iter().map(|s| ChunkId::from_bytes(s)).collect();

    // Every data shard (0..12) and local parity shard (12..14) must recover
    // reading ONLY its 6 local group siblings, never the other group or globals.
    for missing in 0..14 {
        let expected_peers = lrc.local_repair_inputs(missing).unwrap();
        assert_eq!(expected_peers.len(), 6);
        assert!(!expected_peers.contains(&14), "must not read G_0");
        assert!(!expected_peers.contains(&15), "must not read G_1");

        let mut present = vec![true; 16];
        present[missing] = false;
        let plan = lrc.plan_reconstruct(&present).unwrap();
        assert!(plan.is_local_only(), "shard {missing} must use local XOR");
        assert_eq!(plan.shards_read(), expected_peers.as_slice());

        // Empirical zero-touch proof: corrupt ALL 9 non-local shards (other group
        // + global parities) while keeping them marked present. Reconstruction must
        // still recover the exact original shard because those 9 are never read!
        let mut shards = original.clone();
        shards[missing].fill(0xFF);
        for (idx, shard) in shards.iter_mut().enumerate() {
            if idx != missing && !expected_peers.contains(&idx) {
                shard.fill(0xDE);
            }
        }
        lrc.reconstruct_with_plan(&plan, &mut shards).unwrap();
        assert_eq!(
            shards[missing], original[missing],
            "local repair of shard {missing} touched non-local shards!"
        );

        // Also test dedicated reconstruct_local_verified using ONLY the 6 peer slices.
        let peer_slices: Vec<&[u8]> = expected_peers
            .iter()
            .map(|&idx| original[idx].as_slice())
            .collect();
        let mut healed = vec![0u8; shard_len];
        let report = lrc
            .reconstruct_local_verified(missing, &peer_slices, &mut healed, &hashes)
            .unwrap();
        assert_eq!(healed, original[missing]);
        assert_eq!(report.shards_read, expected_peers);
        assert_eq!(report.reconstructed_shards, vec![missing]);
        assert!(report.corrupted_shards.is_empty());
    }

    // Corrupting one of the 6 local peers makes reconstruct_local_verified fail closed.
    let peers = lrc.local_repair_inputs(3).unwrap();
    let mut bad_peers: Vec<Vec<u8>> = peers.iter().map(|&idx| original[idx].clone()).collect();
    bad_peers[2][17] ^= 0x01;
    let mut out = vec![0u8; shard_len];
    assert!(matches!(
        lrc.reconstruct_local_verified(3, &bad_peers, &mut out, &hashes),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn lrc_12_2_2_four_shard_unrecoverable_fails_closed() {
    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let original = encode_all_shards(&lrc, 512, 0x4444);

    // 4 missing shards in the same local group -> rank 3 < 4 -> unrecoverable.
    let mut present = vec![true; 16];
    present[0] = false;
    present[1] = false;
    present[2] = false;
    present[3] = false;
    assert!(matches!(
        lrc.plan_reconstruct(&present),
        Err(Error::Corruption(_))
    ));

    // D_0 + L_0 + G_0 + G_1 missing -> zero surviving parity equations touch D_0.
    let mut present2 = vec![true; 16];
    present2[0] = false;
    present2[12] = false;
    present2[14] = false;
    present2[15] = false;
    assert!(matches!(
        lrc.plan_reconstruct(&present2),
        Err(Error::Corruption(_))
    ));

    // Meanwhile a recoverable 4-shard pattern (1 in each local group + both globals)
    // still succeeds via local peel + re-encode.
    let mut present_ok = vec![true; 16];
    present_ok[2] = false;
    present_ok[9] = false;
    present_ok[14] = false;
    present_ok[15] = false;
    let mut shards = original.clone();
    for &idx in &[2, 9, 14, 15] {
        shards[idx].fill(0);
    }
    lrc.reconstruct(&mut shards, &present_ok).unwrap();
    assert_eq!(shards, original);
}

// ---------------------------------------------------------------------------
// 5. BLAKE3 Verification & Self-Healing Tests
// ---------------------------------------------------------------------------

#[test]
fn verified_detects_and_heals_corrupted_rs_and_lrc_shards() {
    // --- RS(4, 2) ---
    let rs = ReedSolomon::new(4, 2).unwrap();
    let shard_len = 4099;
    let data: Vec<Vec<u8>> = (0..4)
        .map(|i| deterministic_bytes(900 + i as u64, shard_len))
        .collect();
    let mut parity: Vec<Vec<u8>> = (0..2).map(|_| vec![0u8; shard_len]).collect();
    let hashes = encode_verified(&rs, &data, &mut parity).unwrap();
    let mut original = data;
    original.extend(parity);

    // 1. All intact -> no work done.
    let mut clean = original.clone();
    let report = reconstruct_verified(&rs, &mut clean, &[true; 6], &hashes).unwrap();
    assert!(report.corrupted_shards.is_empty());
    assert!(report.reconstructed_shards.is_empty());
    assert!(report.shards_read.is_empty());

    // 2. Single silently corrupted data shard (marked present = true).
    let mut shards = original.clone();
    shards[2][1234] ^= 0x80;
    let report = reconstruct_verified(&rs, &mut shards, &[true; 6], &hashes).unwrap();
    assert_eq!(report.corrupted_shards, vec![2]);
    assert_eq!(report.reconstructed_shards, vec![2]);
    assert_eq!(shards, original);

    // 3. Single silently corrupted parity shard.
    let mut shards = original.clone();
    shards[5][0] ^= 0x01;
    let report = reconstruct_verified(&rs, &mut shards, &[true; 6], &hashes).unwrap();
    assert_eq!(report.corrupted_shards, vec![5]);
    assert_eq!(report.reconstructed_shards, vec![5]);
    assert_eq!(shards, original);

    // 4. Combined missing data shard + silently corrupted parity shard (2 total faults).
    let mut shards = original.clone();
    shards[0].fill(0);
    shards[4][777] ^= 0x42;
    let present = [false, true, true, true, true, true];
    let report = reconstruct_verified(&rs, &mut shards, &present, &hashes).unwrap();
    assert_eq!(report.corrupted_shards, vec![4]);
    assert_eq!(report.reconstructed_shards, vec![0, 4]);
    assert_eq!(shards, original);

    // 5. Missing + 2 corrupted = 3 faults > m=2 -> fail closed with Error::Corruption.
    let mut shards = original.clone();
    shards[0].fill(0);
    shards[1][10] ^= 0x01;
    shards[4][20] ^= 0x02;
    let err = reconstruct_verified(&rs, &mut shards, &present, &hashes).unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));

    // 6. Post-reconstruction verification catches mismatched expected hash.
    let mut bad_hashes = hashes.clone();
    bad_hashes[0].0[0] ^= 0xFF;
    let mut shards = original.clone();
    shards[0].fill(0);
    let err = reconstruct_verified(&rs, &mut shards, &present, &bad_hashes).unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));

    // --- LRC(12, 2, 2) ---
    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let data: Vec<Vec<u8>> = (0..12)
        .map(|i| deterministic_bytes(2000 + i as u64, 1337))
        .collect();
    let mut parity: Vec<Vec<u8>> = (0..4).map(|_| vec![0u8; 1337]).collect();
    let lrc_hashes = encode_verified(&lrc, &data, &mut parity).unwrap();
    let mut lrc_orig = data;
    lrc_orig.extend(parity);

    // Single silently corrupted data shard heals via local 6-shard XOR!
    let mut shards = lrc_orig.clone();
    shards[7][500] ^= 0x55;
    let report = reconstruct_verified(&lrc, &mut shards, &[true; 16], &lrc_hashes).unwrap();
    assert_eq!(report.corrupted_shards, vec![7]);
    assert_eq!(report.reconstructed_shards, vec![7]);
    assert_eq!(report.shards_read, vec![6, 8, 9, 10, 11, 13]);
    assert_eq!(shards, lrc_orig);

    // Combined: 1 missing (D_1) + 1 corrupted data (D_2) + 1 corrupted local parity (L_0) = 3 faults.
    let mut shards = lrc_orig.clone();
    shards[1].fill(0);
    shards[2][13] ^= 0xFF;
    shards[12][99] ^= 0x01;
    let mut present = [true; 16];
    present[1] = false;
    let report = reconstruct_verified(&lrc, &mut shards, &present, &lrc_hashes).unwrap();
    assert_eq!(report.corrupted_shards, vec![2, 12]);
    assert_eq!(report.reconstructed_shards, vec![1, 2, 12]);
    assert_eq!(shards, lrc_orig);
}

// ---------------------------------------------------------------------------
// 6. Multi-chunk Streaming ShardHasher Round-Trip (64 KiB stripes)
// ---------------------------------------------------------------------------

#[test]
fn streaming_64kib_stripe_encode_corrupt_detect_and_heal_roundtrip() {
    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let k = lrc.data_shards();
    let p = lrc.parity_shards();
    let total = lrc.total_shards();

    // 4 full 64 KiB stripe chunks + 1 unaligned 13,579-byte tail = 275,723 bytes/shard.
    let shard_len = 4 * STRIPE_CHUNK_BYTES + 13_579;
    let orig_data: Vec<Vec<u8>> = (0..k)
        .map(|i| deterministic_bytes(5000 + i as u64, shard_len))
        .collect();

    // Simulate streaming encode with reusable 64 KiB caller-supplied buffers.
    let mut stored_shards: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; shard_len]).collect();
    let mut data_bufs: Vec<Vec<u8>> = (0..k).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
    let mut parity_bufs: Vec<Vec<u8>> = (0..p).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
    let mut encode_hasher = ShardHasher::new(total).unwrap();

    for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
        let chunk_len = (shard_len - offset).min(STRIPE_CHUNK_BYTES);
        for j in 0..k {
            data_bufs[j][..chunk_len].copy_from_slice(&orig_data[j][offset..offset + chunk_len]);
        }
        let d_refs: Vec<&[u8]> = data_bufs.iter().map(|b| &b[..chunk_len]).collect();
        let mut p_refs: Vec<&mut [u8]> = parity_bufs
            .iter_mut()
            .map(|b| &mut b[..chunk_len])
            .collect();

        lrc.encode(&d_refs, &mut p_refs).unwrap();
        encode_hasher
            .update_data_and_parity(&d_refs, &p_refs)
            .unwrap();

        for j in 0..k {
            stored_shards[j][offset..offset + chunk_len]
                .copy_from_slice(&data_bufs[j][..chunk_len]);
        }
        for i in 0..p {
            stored_shards[k + i][offset..offset + chunk_len]
                .copy_from_slice(&parity_bufs[i][..chunk_len]);
        }
    }

    let expected_hashes = encode_hasher.finalize();
    // Streaming incremental BLAKE3 must match whole-shard ChunkId bit-for-bit.
    for (idx, shard) in stored_shards.iter().enumerate() {
        assert_eq!(expected_hashes[idx], ChunkId::from_bytes(shard));
    }

    // Corrupt shard 11 in the 3rd chunk AND mark shards 0 and 1 as missing (3 faults total).
    let original_snapshot = stored_shards.clone();
    stored_shards[0].fill(0);
    stored_shards[1].fill(0);
    stored_shards[11][2 * STRIPE_CHUNK_BYTES + 42] ^= 0x3C;

    let mut present = vec![true; total];
    present[0] = false;
    present[1] = false;

    // Streaming Pass 1: verify present shards across 64 KiB chunks.
    let mut read_hasher = ShardHasher::new(total).unwrap();
    for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
        let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);
        let chunk_views: Vec<&[u8]> = stored_shards.iter().map(|s| &s[offset..end]).collect();
        read_hasher.update_present(&chunk_views, &present).unwrap();
    }
    let corrupted = read_hasher
        .detect_corrupted(&expected_hashes, &present)
        .unwrap();
    assert_eq!(corrupted, vec![11]);

    // Demote corrupted shard and precompute decode plan ONCE for the entire segment.
    for &idx in &corrupted {
        present[idx] = false;
    }
    let plan = lrc.plan_reconstruct(&present).unwrap();

    // Streaming Pass 2: heal chunk-by-chunk with reusable buffers + verify healed hashes.
    let mut heal_bufs: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
    let mut heal_hasher = ShardHasher::new(total).unwrap();
    let mut healed_shards: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; shard_len]).collect();

    for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
        let chunk_len = (shard_len - offset).min(STRIPE_CHUNK_BYTES);
        for idx in 0..total {
            if present[idx] {
                heal_bufs[idx][..chunk_len]
                    .copy_from_slice(&stored_shards[idx][offset..offset + chunk_len]);
            } else {
                heal_bufs[idx][..chunk_len].fill(0);
            }
        }
        let mut views: Vec<&mut [u8]> = heal_bufs.iter_mut().map(|b| &mut b[..chunk_len]).collect();
        lrc.reconstruct_with_plan(&plan, &mut views).unwrap();
        heal_hasher.update_stripe(&views).unwrap();

        for idx in 0..total {
            healed_shards[idx][offset..offset + chunk_len]
                .copy_from_slice(&heal_bufs[idx][..chunk_len]);
        }
    }

    heal_hasher
        .verify_subset(&expected_hashes, &[0, 1, 11])
        .unwrap();
    heal_hasher.verify(&expected_hashes).unwrap();
    assert_eq!(healed_shards, original_snapshot);

    // Reset + reuse check.
    heal_hasher.reset();
    for (idx, shard) in healed_shards.iter().enumerate() {
        heal_hasher.update_shard(idx, shard).unwrap();
    }
    heal_hasher.verify(&expected_hashes).unwrap();
}
