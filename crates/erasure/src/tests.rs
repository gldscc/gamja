#![forbid(unsafe_code)]

use crate::{
    ChunkId, ErasureCodec, Error, LocalReconstructionCode, ReedSolomon, ShardHasher,
    encode_verified,
    galois::{
        GF_EXP, GF_INV, GF_LOG, PRIMITIVE_POLY, gf_add, gf_div, gf_inv, gf_mul, gf_mul_table,
        gf_pow, invert_square, mat_mul, select_and_invert_rows,
    },
    reconstruct_verified,
};
use model::STRIPE_CHUNK_BYTES;

fn det_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = (seed ^ 0x9E37_79B9_7F4A_7C15).max(1);
    let mut out = vec![0u8; len];
    for c in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let b = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        c.copy_from_slice(&b[..c.len()]);
    }
    out
}

fn gf_mul_ref(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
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

fn encode_all<C: ErasureCodec>(c: &C, len: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = (0..c.data_shards())
        .map(|i| det_bytes(seed + i as u64 + 1, len))
        .collect();
    let mut p: Vec<Vec<u8>> = (0..c.parity_shards()).map(|_| vec![0u8; len]).collect();
    c.encode(&all, &mut p).unwrap();
    all.extend(p);
    all
}

fn for_each_combo(
    n: usize,
    r: usize,
    start: usize,
    cur: &mut Vec<usize>,
    f: &mut impl FnMut(&[usize]),
) {
    if cur.len() == r {
        f(cur);
        return;
    }
    for i in start..=(n - (r - cur.len())) {
        cur.push(i);
        for_each_combo(n, r, i + 1, cur, f);
        cur.pop();
    }
}

#[test]
fn galois_tables_arithmetic_and_matrix_inversion_exhaustive() {
    assert_eq!(
        (
            GF_EXP[0],
            GF_EXP[255],
            GF_EXP[510],
            GF_EXP[511],
            gf_inv(0),
            GF_INV[0]
        ),
        (1, 1, 1, 2, None, 0)
    );
    let mut seen = [false; 256];
    for i in 0..255 {
        let v = GF_EXP[i];
        assert!(
            v != 0 && !seen[v as usize] && GF_EXP[i + 255] == v && GF_LOG[v as usize] == i as u8
        );
        seen[v as usize] = true;
    }
    for a in 0u8..=255 {
        let (lo, hi) = gf_mul_table(a);
        if a != 0 {
            let inv = gf_inv(a).unwrap();
            assert!(inv == GF_INV[a as usize] && gf_mul(a, inv) == 1 && gf_div(a, a) == Some(1));
        } else {
            assert_eq!(gf_div(1, 0), None);
        }
        assert_eq!(
            (gf_pow(a, 0), gf_pow(a, 1), gf_pow(a, 2)),
            (1, a, gf_mul(a, a))
        );
        for b in 0u8..=255 {
            let exp = gf_mul_ref(a, b);
            assert_eq!(
                (
                    gf_add(a, b),
                    gf_mul(a, b),
                    lo[(b & 0x0F) as usize] ^ hi[(b >> 4) as usize]
                ),
                (a ^ b, exp, exp)
            );
        }
    }
    let a = [
        1, 1, 1, GF_EXP[1], GF_EXP[2], GF_EXP[3], GF_EXP[2], GF_EXP[4], GF_EXP[6],
    ];
    let inv = invert_square(&a, 3).unwrap();
    assert_eq!(mat_mul(&a, 3, 3, &inv, 3), [1, 0, 0, 0, 1, 0, 0, 0, 1]);
    assert_eq!(
        invert_square(&[1, 2, 3, 4, 5, 6, 1 ^ 4, 2 ^ 5, 3 ^ 6], 3),
        None
    );
    let rows = vec![
        vec![1, 1],
        vec![0, 0],
        vec![3, 3],
        vec![GF_EXP[1], GF_EXP[2]],
    ];
    let (sel, sinv) = select_and_invert_rows(&rows, 2).unwrap();
    assert_eq!(sel, [0, 3]);
    assert_eq!(
        mat_mul(
            &[rows[0].as_slice(), rows[3].as_slice()].concat(),
            2,
            2,
            &sinv,
            2
        ),
        [1, 0, 0, 1]
    );
    assert_eq!(
        select_and_invert_rows(&[vec![1, 1], vec![0, 0], vec![5, 5]], 2),
        None
    );
}

#[test]
fn rs_combinations_pure_xor_and_fail_closed() {
    for (k, m) in [(0, 1), (1, 0), (255, 1)] {
        assert!(matches!(
            ReedSolomon::new(k, m),
            Err(Error::InvalidArgument(_))
        ));
    }
    assert!(ReedSolomon::new(254, 1).is_ok());

    for (k, m, len) in [(2, 1, 1029), (4, 2, 1537), (10, 4, 257)] {
        let rs = ReedSolomon::new(k, m).unwrap();
        assert!(rs.parity_row(0).iter().all(|&c| c == 1));
        let orig = encode_all(&rs, len, (k as u64) * 100 + m as u64);
        let total = rs.total_shards();
        let (mut cur, mut count) = (Vec::new(), 0usize);
        for num in 1..=m {
            for_each_combo(total, num, 0, &mut cur, &mut |miss| {
                let mut present = vec![true; total];
                let mut shards = orig.clone();
                for &i in miss {
                    present[i] = false;
                    shards[i].fill(0xAA);
                }
                let plan = rs.plan_reconstruct(&present).unwrap();
                if miss.len() == 1 && miss[0] < k {
                    assert!(plan.is_pure_xor());
                }
                rs.reconstruct_with_plan(&plan, &mut shards).unwrap();
                assert_eq!(shards, orig);
                count += 1;
            });
        }
        assert!(count > 0);
        let mut p_head = vec![true; total];
        p_head[..=m].fill(false);
        assert!(matches!(
            rs.reconstruct(&mut orig.clone(), &p_head),
            Err(Error::Corruption(_))
        ));
        let mut p_tail = vec![true; total];
        p_tail[total - m - 1..].fill(false);
        assert!(matches!(
            rs.plan_reconstruct(&p_tail),
            Err(Error::Corruption(_))
        ));
    }

    let rs21 = ReedSolomon::new(2, 1).unwrap();
    assert!(
        rs21.plan_reconstruct(&[true, true, false])
            .unwrap()
            .is_pure_xor()
    );
    let rs42 = ReedSolomon::new(4, 2).unwrap();
    let mut z = encode_all(&rs42, 0, 1);
    rs42.reconstruct(&mut z, &[false, true, true, false, true, true])
        .unwrap();
    assert!(z.iter().all(Vec::is_empty));
    let orig = encode_all(&rs42, STRIPE_CHUNK_BYTES + 313, 42);
    let mut big = orig.clone();
    big[1].fill(0);
    big[4].fill(0);
    rs42.reconstruct(&mut big, &[true, false, true, true, false, true])
        .unwrap();
    assert_eq!(big, orig);
}

#[test]
fn lrc_12_2_2_all_696_erasures_local_repair_and_four_shard_bounds() {
    for (k, l, g) in [(0, 2, 2), (12, 0, 2), (12, 2, 0), (11, 2, 2), (252, 2, 2)] {
        assert!(matches!(
            LocalReconstructionCode::new(k, l, g),
            Err(Error::InvalidArgument(_))
        ));
    }
    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let total = lrc.total_shards();
    assert_eq!(total, 16);

    // All 696 1/2/3-shard erasures.
    let orig = encode_all(&lrc, 271, 0x12_02_02);
    let (mut cur, mut tested) = (Vec::new(), 0usize);
    for num in 1..=3 {
        for_each_combo(total, num, 0, &mut cur, &mut |miss| {
            let mut present = vec![true; total];
            let mut shards = orig.clone();
            for &i in miss {
                present[i] = false;
                shards[i].fill(0xCC);
            }
            lrc.reconstruct(&mut shards, &present).unwrap();
            assert_eq!(shards, orig);
            tested += 1;
        });
    }
    assert_eq!(tested, 696);

    // Single-shard local repair reads ONLY 6 local peers (zero-touch proof) + verified local repair.
    let orig_loc = encode_all(&lrc, 2051, 0x7777);
    let hashes: Vec<ChunkId> = orig_loc.iter().map(|s| ChunkId::from_bytes(s)).collect();
    for miss in 0..14 {
        let peers = lrc.local_repair_inputs(miss).unwrap();
        assert!(peers.len() == 6 && !peers.contains(&14) && !peers.contains(&15));
        let mut present = vec![true; 16];
        present[miss] = false;
        let plan = lrc.plan_reconstruct(&present).unwrap();
        assert!(plan.is_local_only() && plan.shards_read() == peers.as_slice());
        let mut shards = orig_loc.clone();
        for (idx, sh) in shards.iter_mut().enumerate() {
            if idx != miss && !peers.contains(&idx) {
                sh.fill(0xDE);
            }
        }
        shards[miss].fill(0xFF);
        lrc.reconstruct_with_plan(&plan, &mut shards).unwrap();
        assert_eq!(shards[miss], orig_loc[miss]);
        let ps: Vec<&[u8]> = peers.iter().map(|&i| orig_loc[i].as_slice()).collect();
        let mut healed = vec![0u8; 2051];
        let rep = lrc
            .reconstruct_local_verified(miss, &ps, &mut healed, &hashes)
            .unwrap();
        assert!(
            healed == orig_loc[miss]
                && rep.shards_read == peers
                && rep.reconstructed_shards == [miss]
                && rep.corrupted_shards.is_empty()
        );
    }
    let mut bad_peers: Vec<Vec<u8>> = lrc
        .local_repair_inputs(3)
        .unwrap()
        .iter()
        .map(|&i| orig_loc[i].clone())
        .collect();
    bad_peers[2][17] ^= 0x01;
    assert!(matches!(
        lrc.reconstruct_local_verified(3, &bad_peers, &mut vec![0; 2051], &hashes),
        Err(Error::Corruption(_))
    ));

    // 4-shard unrecoverable vs recoverable.
    for unrec in [[0, 1, 2, 3], [0, 12, 14, 15]] {
        let mut p = vec![true; 16];
        unrec.iter().for_each(|&i| p[i] = false);
        assert!(matches!(
            lrc.plan_reconstruct(&p),
            Err(Error::Corruption(_))
        ));
    }
    let mut p_ok = vec![true; 16];
    let mut s_ok = orig.clone();
    for i in [2, 9, 14, 15] {
        p_ok[i] = false;
        s_ok[i].fill(0);
    }
    lrc.reconstruct(&mut s_ok, &p_ok).unwrap();
    assert_eq!(s_ok, orig);
}

#[test]
fn verified_self_healing_and_streaming_64kib_shard_hasher_roundtrip() {
    let rs = ReedSolomon::new(4, 2).unwrap();
    let d: Vec<Vec<u8>> = (0..4).map(|i| det_bytes(900 + i as u64, 4099)).collect();
    let mut p: Vec<Vec<u8>> = (0..2).map(|_| vec![0u8; 4099]).collect();
    let hashes = encode_verified(&rs, &d, &mut p).unwrap();
    let mut orig = d;
    orig.extend(p);

    let r0 = reconstruct_verified(&rs, &mut orig.clone(), &[true; 6], &hashes).unwrap();
    assert!(
        r0.corrupted_shards.is_empty()
            && r0.reconstructed_shards.is_empty()
            && r0.shards_read.is_empty()
    );

    for (corrupt_idx, flip_pos) in [(2, 1234), (5, 0)] {
        let mut s = orig.clone();
        s[corrupt_idx][flip_pos] ^= 0x80;
        let rep = reconstruct_verified(&rs, &mut s, &[true; 6], &hashes).unwrap();
        assert!(
            rep.corrupted_shards == [corrupt_idx]
                && rep.reconstructed_shards == [corrupt_idx]
                && s == orig
        );
    }

    let mut s = orig.clone();
    s[0].fill(0);
    s[4][777] ^= 0x42;
    let p_miss0 = [false, true, true, true, true, true];
    let rep = reconstruct_verified(&rs, &mut s, &p_miss0, &hashes).unwrap();
    assert!(rep.corrupted_shards == [4] && rep.reconstructed_shards == [0, 4] && s == orig);

    let mut s3 = orig.clone();
    s3[0].fill(0);
    s3[1][10] ^= 1;
    s3[4][20] ^= 2;
    assert!(matches!(
        reconstruct_verified(&rs, &mut s3, &p_miss0, &hashes),
        Err(Error::Corruption(_))
    ));
    let mut bad_h = hashes.clone();
    bad_h[0].0[0] ^= 0xFF;
    let mut sb = orig.clone();
    sb[0].fill(0);
    assert!(matches!(
        reconstruct_verified(&rs, &mut sb, &p_miss0, &bad_h),
        Err(Error::Corruption(_))
    ));

    let lrc = LocalReconstructionCode::new(12, 2, 2).unwrap();
    let ld: Vec<Vec<u8>> = (0..12).map(|i| det_bytes(2000 + i as u64, 1337)).collect();
    let mut lp: Vec<Vec<u8>> = (0..4).map(|_| vec![0u8; 1337]).collect();
    let lh = encode_verified(&lrc, &ld, &mut lp).unwrap();
    let mut lorig = ld;
    lorig.extend(lp);
    let mut ls = lorig.clone();
    ls[7][500] ^= 0x55;
    let lrep = reconstruct_verified(&lrc, &mut ls, &[true; 16], &lh).unwrap();
    assert!(
        lrep.corrupted_shards == [7] && lrep.shards_read == [6, 8, 9, 10, 11, 13] && ls == lorig
    );
    let mut ls3 = lorig.clone();
    ls3[1].fill(0);
    ls3[2][13] ^= 0xFF;
    ls3[12][99] ^= 0x01;
    let mut lp1 = [true; 16];
    lp1[1] = false;
    let lrep3 = reconstruct_verified(&lrc, &mut ls3, &lp1, &lh).unwrap();
    assert!(
        lrep3.corrupted_shards == [2, 12]
            && lrep3.reconstructed_shards == [1, 2, 12]
            && ls3 == lorig
    );

    // Streaming 64 KiB stripe ShardHasher roundtrip.
    let (k, par, total, slen) = (
        lrc.data_shards(),
        lrc.parity_shards(),
        lrc.total_shards(),
        4 * STRIPE_CHUNK_BYTES + 13_579,
    );
    let orig_data: Vec<Vec<u8>> = (0..k).map(|i| det_bytes(5000 + i as u64, slen)).collect();
    let mut stored: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; slen]).collect();
    let mut dbufs: Vec<Vec<u8>> = (0..k).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
    let mut pbufs: Vec<Vec<u8>> = (0..par).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
    let mut enc_h = ShardHasher::new(total).unwrap();
    for off in (0..slen).step_by(STRIPE_CHUNK_BYTES) {
        let clen = (slen - off).min(STRIPE_CHUNK_BYTES);
        for j in 0..k {
            dbufs[j][..clen].copy_from_slice(&orig_data[j][off..off + clen]);
        }
        let d_refs: Vec<&[u8]> = dbufs.iter().map(|b| &b[..clen]).collect();
        let mut p_refs: Vec<&mut [u8]> = pbufs.iter_mut().map(|b| &mut b[..clen]).collect();
        lrc.encode(&d_refs, &mut p_refs).unwrap();
        enc_h.update_data_and_parity(&d_refs, &p_refs).unwrap();
        for j in 0..k {
            stored[j][off..off + clen].copy_from_slice(&dbufs[j][..clen]);
        }
        for i in 0..par {
            stored[k + i][off..off + clen].copy_from_slice(&pbufs[i][..clen]);
        }
    }
    let exp_h = enc_h.finalize();
    for (i, sh) in stored.iter().enumerate() {
        assert_eq!(exp_h[i], ChunkId::from_bytes(sh));
    }

    let snap = stored.clone();
    stored[0].fill(0);
    stored[1].fill(0);
    stored[11][2 * STRIPE_CHUNK_BYTES + 42] ^= 0x3C;
    let mut pres = vec![true; total];
    pres[0] = false;
    pres[1] = false;
    let mut rd_h = ShardHasher::new(total).unwrap();
    for off in (0..slen).step_by(STRIPE_CHUNK_BYTES) {
        let end = (off + STRIPE_CHUNK_BYTES).min(slen);
        let views: Vec<&[u8]> = stored.iter().map(|s| &s[off..end]).collect();
        rd_h.update_present(&views, &pres).unwrap();
    }
    let corrupted = rd_h.detect_corrupted(&exp_h, &pres).unwrap();
    assert_eq!(corrupted, [11]);
    pres[11] = false;
    let plan = lrc.plan_reconstruct(&pres).unwrap();
    let (mut hbufs, mut hh, mut healed) = (
        (0..total)
            .map(|_| vec![0u8; STRIPE_CHUNK_BYTES])
            .collect::<Vec<_>>(),
        ShardHasher::new(total).unwrap(),
        (0..total).map(|_| vec![0u8; slen]).collect::<Vec<_>>(),
    );
    for off in (0..slen).step_by(STRIPE_CHUNK_BYTES) {
        let clen = (slen - off).min(STRIPE_CHUNK_BYTES);
        for i in 0..total {
            if pres[i] {
                hbufs[i][..clen].copy_from_slice(&stored[i][off..off + clen]);
            } else {
                hbufs[i][..clen].fill(0);
            }
        }
        let mut views: Vec<&mut [u8]> = hbufs.iter_mut().map(|b| &mut b[..clen]).collect();
        lrc.reconstruct_with_plan(&plan, &mut views).unwrap();
        hh.update_stripe(&views).unwrap();
        for i in 0..total {
            healed[i][off..off + clen].copy_from_slice(&hbufs[i][..clen]);
        }
    }
    hh.verify_subset(&exp_h, &[0, 1, 11]).unwrap();
    hh.verify(&exp_h).unwrap();
    assert_eq!(healed, snap);
    hh.reset();
    for (i, sh) in healed.iter().enumerate() {
        hh.update_shard(i, sh).unwrap();
    }
    hh.verify(&exp_h).unwrap();
}
