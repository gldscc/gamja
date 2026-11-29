#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use crate::{
    DistanceMetric, Error, FastScanBlock32, Float16Quantizer, Float32Quantizer,
    Int8ScalarQuantizer, KmeansConfig, Quantizer, QuantizerKind, QueryLut4, RaBitQ4Quantizer,
    RawEncoding, SearchParams, SearchScratch,
    f16::{f16_to_f32, f32_to_f16},
    fwht::FwhtRotator,
    kmeans::train_kmeans,
    simd,
    spfresh::{
        CentroidDirectory, DIRECTORY_MAGIC, InMemoryPostingStorage, POSTING_MAGIC, PostingList,
        PostingListId, SpfreshConfig, SpfreshSearchCtx, VectorDelete, VectorRecordId, VectorUpsert,
        apply_mutations, search_spfresh, search_spfresh_with_rerank,
    },
};

struct TestRng(u64);

impl TestRng {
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

    fn next_normal(&mut self) -> f32 {
        // CLT approximation of N(0, 1) using 12 uniform samples.
        let mut sum = 0.0f32;
        for _ in 0..12 {
            sum += ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        }
        sum - 6.0
    }
}

fn build_spfresh_index(
    ids: &[u64],
    vectors: &[f32],
    dim: usize,
    cfg: SpfreshConfig,
) -> (CentroidDirectory, InMemoryPostingStorage) {
    let mut dir = CentroidDirectory::new(cfg).unwrap();
    let mut storage = InMemoryPostingStorage::new();
    let upserts: Vec<VectorUpsert<'_>> = ids
        .iter()
        .enumerate()
        .map(|(i, &id)| VectorUpsert {
            id,
            version: 1,
            pk_hash: id % 7,
            old_list_id: None,
            vector: &vectors[i * dim..(i + 1) * dim],
        })
        .collect();
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[]).unwrap();
    storage.apply(&outcome);
    dir = outcome.directory;
    (dir, storage)
}

#[test]
fn simd_vs_scalar_parity_across_all_dimensions() {
    let dims: [usize; 14] = [0, 1, 3, 7, 8, 15, 16, 31, 32, 63, 128, 384, 768, 1536];
    let mut rng = TestRng::new(0x1234_5678_9abc_def0);

    for &dim in &dims {
        let a: Vec<f32> = (0..dim).map(|_| rng.next_f32_signed() * 3.0).collect();
        let b: Vec<f32> = (0..dim).map(|_| rng.next_f32_signed() * 3.0).collect();

        let l2_simd = simd::l2_squared_f32(&a, &b);
        let l2_ref = simd::l2_squared_f32_scalar(&a, &b);
        let l2_tol = 1e-4 * l2_ref.abs().max(1.0);
        assert!(
            (l2_simd - l2_ref).abs() <= l2_tol,
            "l2 mismatch at dim={dim}: simd={l2_simd} ref={l2_ref}"
        );

        let dot_simd = simd::dot_f32(&a, &b);
        let dot_ref = simd::dot_f32_scalar(&a, &b);
        let dot_tol = 1e-4 * dot_ref.abs().max(1.0);
        assert!(
            (dot_simd - dot_ref).abs() <= dot_tol,
            "dot mismatch at dim={dim}: simd={dot_simd} ref={dot_ref}"
        );

        let cos_simd = simd::cosine_distance_f32(&a, &b);
        let cos_ref = simd::cosine_distance_f32_scalar(&a, &b);
        assert!(
            (cos_simd - cos_ref).abs() <= 1e-4,
            "cosine mismatch at dim={dim}: simd={cos_simd} ref={cos_ref}"
        );

        let ai: Vec<i8> = (0..dim).map(|_| (rng.next_u64() & 0xFF) as i8).collect();
        let bi: Vec<i8> = (0..dim).map(|_| (rng.next_u64() & 0xFF) as i8).collect();
        assert_eq!(
            simd::dot_i8(&ai, &bi),
            simd::dot_i8_scalar(&ai, &bi),
            "dot_i8 mismatch at dim={dim}"
        );

        let byte_len = dim.div_ceil(8);
        let au: Vec<u8> = (0..byte_len).map(|_| rng.next_u64() as u8).collect();
        let bu: Vec<u8> = (0..byte_len).map(|_| rng.next_u64() as u8).collect();
        assert_eq!(
            simd::hamming_binary(&au, &bu),
            simd::hamming_binary_scalar(&au, &bu),
            "hamming_binary mismatch at dim={dim} bytes={byte_len}"
        );
    }
}

#[test]
fn simd_edge_cases_zero_norms_and_extreme_i8() {
    let zeros = vec![0.0f32; 37];
    let unit = vec![1.0f32; 37];
    assert_eq!(simd::cosine_distance_f32(&zeros, &unit), 1.0);
    assert_eq!(simd::cosine_distance_f32(&zeros, &zeros), 1.0);
    assert!(simd::cosine_distance_f32(&unit, &unit).abs() < 1e-6);

    let neg_unit = vec![-1.0f32; 37];
    assert!((simd::cosine_distance_f32(&unit, &neg_unit) - 2.0).abs() < 1e-6);

    // Worst-case i8 values (-128 * -128 = 16384; pairs sum to 32768 which overflows i16).
    let a = vec![-128i8; 67];
    let b = vec![-128i8; 67];
    assert_eq!(simd::dot_i8(&a, &b), 67 * 16384);
}

#[test]
fn f16_ieee754_edge_cases_and_roundtrip() {
    assert_eq!(f32_to_f16(0.0), 0x0000);
    assert_eq!(f32_to_f16(-0.0), 0x8000);
    assert_eq!(f16_to_f32(0x0000).to_bits(), 0.0f32.to_bits());
    assert_eq!(f16_to_f32(0x8000).to_bits(), (-0.0f32).to_bits());
    assert_eq!(f32_to_f16(1.0), 0x3C00);
    assert_eq!(f16_to_f32(0x3C00), 1.0);
    assert_eq!(f32_to_f16(-2.0), 0xC000);
    assert_eq!(f16_to_f32(0xC000), -2.0);
    assert_eq!(f32_to_f16(f32::INFINITY), 0x7C00);
    assert_eq!(f32_to_f16(f32::NEG_INFINITY), 0xFC00);
    assert_eq!(f32_to_f16(100_000.0), 0x7C00);
    assert!(f16_to_f32(f32_to_f16(f32::NAN)).is_nan());

    let smallest_sub = f16_to_f32(0x0001);
    assert!((smallest_sub - 5.960_464_5e-8).abs() < 1e-12);
    assert_eq!(f32_to_f16(smallest_sub), 0x0001);

    for bits in 0u16..=u16::MAX {
        let f = f16_to_f32(bits);
        let rt = f32_to_f16(f);
        if f.is_nan() {
            assert!(f16_to_f32(rt).is_nan());
        } else {
            assert_eq!(rt, bits, "f16 roundtrip mismatch for 0x{bits:04X}");
        }
    }
}

#[test]
fn quantizer_roundtrip_and_rabitq_accuracy() {
    let dim = 256;
    let mut rng = TestRng::new(0xfeed_face);
    let vec_a: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
    let vec_b: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();

    let q32 = Float32Quantizer::new(dim);
    let mut code = vec![0u8; q32.code_bytes()];
    let mut meta = vec![0u8; q32.meta_bytes()];
    q32.encode(&vec_a, &mut code, &mut meta).unwrap();
    let mut decoded = vec![0.0f32; dim];
    q32.decode(&code, &meta, &mut decoded).unwrap();
    assert_eq!(decoded, vec_a);

    let q16 = Float16Quantizer::new(dim);
    let mut code16 = vec![0u8; q16.code_bytes()];
    q16.encode(&vec_a, &mut code16, &mut []).unwrap();
    q16.decode(&code16, &[], &mut decoded).unwrap();
    let max_err16 = vec_a
        .iter()
        .zip(decoded.iter())
        .map(|(x, y)| (x - y).abs())
        .fold(0.0f32, f32::max);
    assert!(max_err16 < 0.01, "f16 max err too high: {max_err16}");

    let qi8 = Int8ScalarQuantizer::new(dim);
    assert_eq!(qi8.code_bytes(), dim);
    let mut code8 = vec![0u8; qi8.code_bytes()];
    let mut meta8 = vec![0u8; qi8.meta_bytes()];
    qi8.encode(&vec_a, &mut code8, &mut meta8).unwrap();
    qi8.decode(&code8, &meta8, &mut decoded).unwrap();
    let max_err8 = vec_a
        .iter()
        .zip(decoded.iter())
        .map(|(x, y)| (x - y).abs())
        .fold(0.0f32, f32::max);
    assert!(max_err8 < 0.05, "int8 max err too high: {max_err8}");

    let prep8 = qi8.prepare_query(&vec_b).unwrap();
    let mut scratch = Vec::new();
    let exact_l2 = simd::l2_squared_f32(&vec_a, &vec_b);
    let approx_l2_i8 = qi8.score_prepared(&prep8, DistanceMetric::L2, &code8, &meta8, &mut scratch);
    assert!(
        (approx_l2_i8 - exact_l2).abs() / exact_l2.max(1.0) < 0.03,
        "int8 l2 approx={approx_l2_i8} exact={exact_l2}"
    );

    let q4 = RaBitQ4Quantizer::new(dim);
    assert_eq!(q4.code_bytes(), q4.padded_dim() / 2);
    assert_eq!(q4.meta_bytes(), 16);
    let mut code_4 = vec![0u8; q4.code_bytes()];
    let mut meta_4 = vec![0u8; q4.meta_bytes()];
    q4.encode(&vec_a, &mut code_4, &mut meta_4).unwrap();
    q4.decode(&code_4, &meta_4, &mut decoded).unwrap();
    let decode_cos = simd::cosine_distance_f32(&vec_a, &decoded);
    assert!(
        decode_cos < 0.02,
        "rabitq4 decoded cosine distance too high: {decode_cos}"
    );
    let prep_4 = q4.prepare_query(&vec_b).unwrap();
    let approx_l2_4 =
        q4.score_prepared(&prep_4, DistanceMetric::L2, &code_4, &meta_4, &mut scratch);
    assert!(
        (approx_l2_4 - exact_l2).abs() / exact_l2.max(1.0) < 0.05,
        "rabitq4 l2 approx={approx_l2_4} exact={exact_l2}"
    );
    let exact_cos = simd::cosine_distance_f32(&vec_a, &vec_b);
    let approx_cos_4 = q4.score_prepared(
        &prep_4,
        DistanceMetric::Cosine,
        &code_4,
        &meta_4,
        &mut scratch,
    );
    assert!(
        (approx_cos_4 - exact_cos).abs() < 0.05,
        "rabitq4 cosine approx={approx_cos_4} exact={exact_cos}"
    );
    let exact_dot = -simd::dot_f32(&vec_a, &vec_b);
    let approx_dot_4 =
        q4.score_prepared(&prep_4, DistanceMetric::Dot, &code_4, &meta_4, &mut scratch);
    assert!(
        (approx_dot_4 - exact_dot).abs() / exact_dot.abs().max(1.0) < 0.05,
        "rabitq4 dot approx={approx_dot_4} exact={exact_dot}"
    );
}

#[test]
fn kmeans_is_deterministic_and_bounded() {
    let dim = 32;
    let n = 200;
    let mut rng = TestRng::new(77);
    let vecs: Vec<f32> = (0..n * dim).map(|_| rng.next_normal()).collect();
    let cfg = KmeansConfig {
        nlist: 8,
        max_iters: 15,
        seed: 42,
        max_train_samples: 128,
        tolerance: 1e-5,
        metric: DistanceMetric::L2,
    };
    let m1 = train_kmeans(&vecs, dim, &cfg).unwrap();
    let m2 = train_kmeans(&vecs, dim, &cfg).unwrap();
    assert_eq!(m1.centroids, m2.centroids);
    assert!(m1.iters <= 15);
    assert_eq!(m1.nlist, 8);
}

#[test]
fn spfresh_codec_roundtrip_and_tamper_checks() {
    let dim = 64;
    let mut rng = TestRng::new(0xC0DE_C001);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.raw_encoding = RawEncoding::Float16;
    cfg.max_list_size = 64;
    cfg.min_list_size = 8;

    let centroid: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
    let mut list = PostingList::new(&cfg, 7, 1, centroid.clone());
    // Append 35 vectors (> 1 FastScan32 block) and remove across block boundaries.
    for i in 0..35u64 {
        let v: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
        list.append_vector(100 + i, 1, i % 5, &v).unwrap();
    }
    assert_eq!(list.len(), 35);
    assert_eq!(list.packed_fastscan.len(), 2);

    // Remove middle slot in block 0 (slot 5) and block boundary slot (slot 32, shrinking to 1 block).
    assert!(list.remove_record(105).is_some());
    assert!(list.remove_record(134).is_some());
    assert!(list.remove_record(133).is_some());
    assert_eq!(list.len(), 32);
    assert_eq!(list.packed_fastscan.len(), 1);
    assert!(list.remove_record(999_999).is_none());

    let encoded_list = list.encode().unwrap();
    assert_eq!(&encoded_list[0..8], &POSTING_MAGIC);
    let decoded_list = PostingList::decode(&encoded_list).unwrap();
    assert_eq!(decoded_list.list_id, list.list_id);
    assert_eq!(decoded_list.version, list.version);
    assert_eq!(decoded_list.record_ids, list.record_ids);
    assert_eq!(decoded_list.record_versions, list.record_versions);
    assert_eq!(decoded_list.pk_hashes, list.pk_hashes);
    assert_eq!(decoded_list.rabitq4_metas, list.rabitq4_metas);
    assert_eq!(decoded_list.raw_vecs, list.raw_vecs);
    assert_eq!(decoded_list.packed_fastscan.len(), 1);
    assert_eq!(
        decoded_list.packed_fastscan[0].as_blocks(),
        list.packed_fastscan[0].as_blocks()
    );

    // Tamper and truncation checks on PostingList (fail-closed).
    let mut bad_magic = encoded_list.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        PostingList::decode(&bad_magic),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        PostingList::decode(&encoded_list[..encoded_list.len() - 1]),
        Err(Error::Corruption(_))
    ));
    for off in [12usize, encoded_list.len() / 2, encoded_list.len() - 5] {
        let mut tampered = encoded_list.clone();
        tampered[off] ^= 0x01;
        assert!(
            matches!(PostingList::decode(&tampered), Err(Error::Corruption(_))),
            "posting tamper at {off} was not rejected"
        );
    }

    // CentroidDirectory roundtrip & tamper checks.
    let mut dir = CentroidDirectory::new(cfg).unwrap();
    dir.next_list_id = 8;
    dir.global_version = 42;
    dir.entries.push(crate::spfresh::DirEntry {
        list_id: 7,
        version: list.version,
        count: list.len() as u32,
        centroid,
    });
    let encoded_dir = dir.encode().unwrap();
    assert_eq!(&encoded_dir[0..8], &DIRECTORY_MAGIC);
    let decoded_dir = CentroidDirectory::decode(&encoded_dir).unwrap();
    assert_eq!(decoded_dir, dir);

    assert!(matches!(
        CentroidDirectory::decode(&encoded_dir[..40]),
        Err(Error::Corruption(_))
    ));
    let mut tampered_dir = encoded_dir.clone();
    tampered_dir[20] ^= 0x80;
    assert!(matches!(
        CentroidDirectory::decode(&tampered_dir),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn spfresh_lire_split_merge_and_zero_duplicates() {
    let dim = 32;
    let mut rng = TestRng::new(0x112E_5001);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.max_list_size = 32;
    cfg.min_list_size = 8;
    cfg.k_neighbors = 4;

    let mut dir = CentroidDirectory::new(cfg.clone()).unwrap();
    let mut storage = InMemoryPostingStorage::new();
    let mut live_locs: HashMap<VectorRecordId, (PostingListId, u64)> = HashMap::new();
    let mut all_vectors: HashMap<VectorRecordId, Vec<f32>> = HashMap::new();

    // Continuous multi-batch ingest triggering multiple LIRE splits & boundary reassignments.
    let mut total_splits = 0u64;
    let mut total_reassigned = 0u64;
    let mut next_id = 1u64;
    for batch in 0..8 {
        let mut batch_vecs = Vec::new();
        let mut upserts = Vec::new();
        for j in 0..35 {
            let center_shift = ((batch + j) % 4) as f32 * 4.0;
            let v: Vec<f32> = (0..dim)
                .map(|d| if d == 0 { center_shift } else { 0.0 } + rng.next_normal() * 0.4)
                .collect();
            let id = next_id;
            next_id += 1;
            all_vectors.insert(id, v.clone());
            batch_vecs.push((id, v));
        }
        for (id, v) in &batch_vecs {
            upserts.push(VectorUpsert {
                id: *id,
                version: 1,
                pk_hash: *id % 3,
                old_list_id: None,
                vector: v,
            });
        }
        let outcome = apply_mutations(&dir, &mut storage, &upserts, &[]).unwrap();
        storage.apply(&outcome);
        dir = outcome.directory;
        total_splits += outcome.splits;
        total_reassigned += outcome.reassigned_vectors;

        for &(id, list_id, ver) in &outcome.moved_records {
            live_locs.insert(id, (list_id, ver));
        }

        // Verify zero duplicates & bounded list sizes after every batch.
        let mut seen = HashSet::new();
        for entry in &dir.entries {
            let list = storage.get(entry.list_id).unwrap();
            assert!(
                list.len() <= cfg.max_list_size,
                "list {} exceeded max_list_size: {}",
                entry.list_id,
                list.len()
            );
            for (slot, &rid) in list.record_ids.iter().enumerate() {
                assert!(seen.insert(rid), "duplicate live id {rid}");
                assert_eq!(live_locs.get(&rid).map(|x| x.0), Some(entry.list_id));
                assert_eq!(
                    live_locs.get(&rid).map(|x| x.1),
                    Some(list.record_versions[slot])
                );
            }
        }
        assert_eq!(seen.len(), all_vectors.len());
    }
    assert!(total_splits > 0, "expected LIRE splits during ingest");
    assert!(
        total_reassigned > 0,
        "expected LIRE boundary reassignments across k_neighbors"
    );

    // Update a batch of existing vectors (with old_list_id) and delete most vectors from one list
    // to trigger LIRE merge (< min_list_size).
    let target_list_id = dir.entries[0].list_id;
    let target_list = storage.get(target_list_id).unwrap().clone();
    let keep_count = 3.min(target_list.len());
    let deletes: Vec<VectorDelete> = target_list.record_ids[keep_count..]
        .iter()
        .map(|&id| VectorDelete {
            id,
            list_id: target_list_id,
        })
        .collect();
    for d in &deletes {
        all_vectors.remove(&d.id);
        live_locs.remove(&d.id);
    }

    let update_id = *all_vectors.keys().find(|&&id| id != 0).unwrap();
    let (old_lid, old_ver) = live_locs[&update_id];
    let updated_vec: Vec<f32> = (0..dim).map(|_| rng.next_normal() * 0.5).collect();
    all_vectors.insert(update_id, updated_vec.clone());
    let upserts = [VectorUpsert {
        id: update_id,
        version: old_ver + 1,
        pk_hash: update_id % 3,
        old_list_id: Some(old_lid),
        vector: &updated_vec,
    }];

    let outcome = apply_mutations(&dir, &mut storage, &upserts, &deletes).unwrap();
    assert!(
        outcome.merges > 0,
        "expected LIRE merge when list dropped below min_list_size"
    );
    assert!(
        outcome.deleted_list_ids.contains(&target_list_id) || dir.entry(target_list_id).is_none()
    );
    storage.apply(&outcome);
    dir = outcome.directory;
    for &(id, list_id, ver) in &outcome.moved_records {
        live_locs.insert(id, (list_id, ver));
    }

    // Verify 0 duplicates and exact count after update + delete + merge.
    let mut final_seen = HashSet::new();
    for entry in &dir.entries {
        let list = storage.get(entry.list_id).unwrap();
        assert!(list.len() <= cfg.max_list_size);
        for &rid in &list.record_ids {
            assert!(final_seen.insert(rid));
        }
    }
    assert_eq!(final_seen.len(), all_vectors.len());
}

#[test]
fn spfresh_search_scratch_reuse_and_version_dedup() {
    let dim = 64;
    let mut rng = TestRng::new(2026);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.max_list_size = 48;
    cfg.min_list_size = 8;

    let n = 150usize;
    let ids: Vec<u64> = (0..n as u64).collect();
    let vecs: Vec<f32> = (0..n * dim).map(|_| rng.next_normal()).collect();
    let (mut dir, mut storage) = build_spfresh_index(&ids, &vecs, dim, cfg.clone());

    let mut scratch = SearchScratch::new();
    let params = SearchParams {
        k: 10,
        nprobe: dir.entries.len(),
        oversample: 2,
    };
    let (hits0, probed) = search_spfresh(
        &dir,
        &vecs[0..dim],
        params,
        None,
        |_| true,
        |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(hits0.len(), 10);
    assert_eq!(probed, dir.entries.len());
    let warmup_cap = scratch.reserved_bytes();
    assert!(warmup_cap > 0);

    for q in 1..10 {
        let (hits, _) = search_spfresh(
            &dir,
            &vecs[q * dim..(q + 1) * dim],
            params,
            None,
            |_| true,
            |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(hits.len(), 10);
    }
    assert_eq!(
        scratch.reserved_bytes(),
        warmup_cap,
        "expected zero scratch growth after warmup"
    );

    // Transient version deduplication: inject stale v1 into list[0] and live v9 into list[1].
    if dir.entries.len() >= 2 {
        let l0 = dir.entries[0].list_id;
        let l1 = dir.entries[1].list_id;
        let dup_id = 999_001u64;
        let stale_vec = vec![0.0f32; dim]; // right at origin query!
        let live_vec = vec![50.0f32; dim]; // far from origin query!
        let mut p0 = storage.get(l0).unwrap().clone();
        p0.append_vector(dup_id, 1, 0, &stale_vec).unwrap();
        let mut p1 = storage.get(l1).unwrap().clone();
        p1.append_vector(dup_id, 9, 0, &live_vec).unwrap();
        dir.entry_mut(l0).unwrap().count = p0.len() as u32;
        dir.entry_mut(l1).unwrap().count = p1.len() as u32;

        let mut custom_map = HashMap::new();
        for e in &dir.entries {
            if e.list_id == l0 {
                custom_map.insert(l0, Arc::new(p0.clone()));
            } else if e.list_id == l1 {
                custom_map.insert(l1, Arc::new(p1.clone()));
            } else {
                custom_map.insert(e.list_id, Arc::new(storage.get(e.list_id).unwrap().clone()));
            }
        }
        let query = vec![0.0f32; dim];
        let mut seen_targets = 0usize;
        let (hits, _) = search_spfresh_with_rerank(
            SpfreshSearchCtx::new(
                &dir,
                &query,
                SearchParams {
                    k: 5,
                    nprobe: dir.entries.len(),
                    oversample: 2,
                },
            ),
            |_| true,
            |id| Ok(Arc::clone(&custom_map[&id])),
            |targets, out| {
                seen_targets = targets.len();
                for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                    custom_map[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                }
                Ok(())
            },
            &mut scratch,
        )
        .unwrap();
        assert!(seen_targets <= 10);
        // Stale v1 at origin MUST NOT appear in top 5 since live v9 is at 50.0!
        assert!(
            hits.iter().all(|h| h.id != dup_id),
            "stale record version leaked past deduplication"
        );
    }
    let _ = &mut storage;
}

#[test]
fn spfresh_bounded_topk_recall_at_10_across_quantizers() {
    let dim = 128;
    let num_clusters = 16;
    let per_cluster = 100;
    let total = num_clusters * per_cluster;
    let num_queries = 40;
    let k = 10;

    let mut rng = TestRng::new(0xdead_beef_cafe_babe);
    let mut centers = Vec::with_capacity(num_clusters * dim);
    for _ in 0..num_clusters * dim {
        centers.push(rng.next_normal() * 1.5);
    }

    let ids: Vec<u64> = (0..total as u64).collect();
    let mut vectors = Vec::with_capacity(total * dim);
    for c in 0..num_clusters {
        let center = &centers[c * dim..(c + 1) * dim];
        for _ in 0..per_cluster {
            for &val in center {
                vectors.push(val + rng.next_normal() * 0.25);
            }
        }
    }

    let mut queries = Vec::with_capacity(num_queries * dim);
    for q in 0..num_queries {
        let c = q % num_clusters;
        let center = &centers[c * dim..(c + 1) * dim];
        for &val in center {
            queries.push(val + rng.next_normal() * 0.25);
        }
    }

    let mut truth: Vec<HashSet<u64>> = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let query = &queries[q * dim..(q + 1) * dim];
        let mut dists: Vec<(f32, u64)> = (0..total)
            .map(|i| {
                let d = simd::l2_squared_f32(query, &vectors[i * dim..(i + 1) * dim]);
                (d, ids[i])
            })
            .collect();
        dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        truth.push(dists.into_iter().take(k).map(|(_, id)| id).collect());
    }

    let cases = [
        (QuantizerKind::Float32, RawEncoding::Float32, 4, 4, 0.98),
        (QuantizerKind::Float16, RawEncoding::Float16, 4, 4, 0.98),
        (QuantizerKind::Int8Scalar, RawEncoding::Float16, 4, 6, 0.90),
        (QuantizerKind::RaBitQ4, RawEncoding::Float16, 4, 2, 0.96),
    ];

    for (kind, raw_enc, nprobe, oversample, min_recall) in cases {
        let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, kind);
        cfg.raw_encoding = raw_enc;
        cfg.max_list_size = 128;
        cfg.min_list_size = 16;
        let (dir, storage) = build_spfresh_index(&ids, &vectors, dim, cfg);
        let mut scratch = SearchScratch::new();
        let mut total_hits = 0usize;

        for (q, truth_set) in truth.iter().enumerate() {
            let query = &queries[q * dim..(q + 1) * dim];
            let (hits, _) = search_spfresh(
                &dir,
                query,
                SearchParams {
                    k,
                    nprobe,
                    oversample,
                },
                None,
                |_| true,
                |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
                &mut scratch,
            )
            .unwrap();
            assert_eq!(hits.len(), k);
            for hit in hits {
                if truth_set.contains(&hit.id) {
                    total_hits += 1;
                }
            }
        }
        let recall = (total_hits as f64) / ((num_queries * k) as f64);
        assert!(
            recall >= min_recall,
            "SPFresh Recall@10 for {kind:?} was {recall:.4}, expected >= {min_recall:.2}"
        );
    }
}

#[test]
fn spfresh_cosine_dot_and_pk_filtered_search() {
    let dim = 128;
    let total = 480;
    let num_queries = 20;
    let k = 10;
    let mut rng = TestRng::new(0x9e37_79b9);
    let ids: Vec<u64> = (0..total as u64).collect();
    let vectors: Vec<f32> = (0..total * dim).map(|_| rng.next_normal()).collect();
    let queries: Vec<f32> = (0..num_queries * dim).map(|_| rng.next_normal()).collect();

    for metric in [
        DistanceMetric::L2,
        DistanceMetric::Cosine,
        DistanceMetric::Dot,
    ] {
        for kind in [QuantizerKind::Int8Scalar, QuantizerKind::RaBitQ4] {
            let mut cfg = SpfreshConfig::new(dim, metric, kind);
            cfg.max_list_size = 96;
            cfg.min_list_size = 12;
            let (dir, storage) = build_spfresh_index(&ids, &vectors, dim, cfg);

            let allowed_ids: HashSet<u64> = ids.iter().copied().filter(|id| id % 2 == 0).collect();
            let all_lists: Vec<PostingListId> = dir.entries.iter().map(|e| e.list_id).collect();
            let mut scratch = SearchScratch::new();
            let mut filtered_hits = 0usize;

            for q in 0..num_queries {
                let query = &queries[q * dim..(q + 1) * dim];
                let mut dists: Vec<(f32, u64)> = allowed_ids
                    .iter()
                    .map(|&id| {
                        let i = id as usize;
                        (metric.distance(query, &vectors[i * dim..(i + 1) * dim]), id)
                    })
                    .collect();
                dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                let truth_set: HashSet<u64> = dists.into_iter().take(k).map(|(_, id)| id).collect();

                let (hits, _) = search_spfresh(
                    &dir,
                    query,
                    SearchParams {
                        k,
                        nprobe: all_lists.len(),
                        oversample: 2,
                    },
                    Some(&all_lists),
                    |id| allowed_ids.contains(&id),
                    |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(hits.len(), k);
                assert!(hits.iter().all(|h| allowed_ids.contains(&h.id)));
                filtered_hits += hits.iter().filter(|h| truth_set.contains(&h.id)).count();
            }
            let recall = (filtered_hits as f64) / ((num_queries * k) as f64);
            assert!(
                recall >= 0.95,
                "filtered SPFresh metric={metric:?} kind={kind:?} recall={recall:.4} expected >= 0.95"
            );
        }
    }
}

#[test]
fn fastscan32_simd_vs_scalar_parity() {
    let dims = [32usize, 64, 128, 384, 768, 1536];
    let mut rng = TestRng::new(0x4653_3332_cafe_0001);

    for &dim in &dims {
        let rotator = FwhtRotator::new(dim, FwhtRotator::default_seed());
        for padded_dim in [dim, rotator.padded_dim()] {
            let mut block = FastScanBlock32::new(padded_dim).unwrap();
            let code_bytes = padded_dim / 2;
            let mut per_vec = vec![0u8; code_bytes];
            for lane in 0..32 {
                for b in &mut per_vec {
                    *b = (rng.next_u64() & 0xFF) as u8;
                }
                block.pack_vector(lane, &per_vec).unwrap();
            }

            let rotated_query: Vec<f32> =
                (0..padded_dim).map(|_| rng.next_normal() * 2.0).collect();
            let qlut = QueryLut4::from_rotated_query(&rotated_query).unwrap();

            let mut out_simd = [0xFFFF_FFFFu32; 32];
            let mut out_scalar = [0xEEEE_EEEEu32; 32];
            simd::fastscan32_accumulate_blocks(block.as_blocks(), qlut.luts(), &mut out_simd);
            simd::fastscan32_lut_blocks_scalar(block.as_blocks(), qlut.luts(), &mut out_scalar);
            assert_eq!(
                out_simd, out_scalar,
                "FastScan32 SIMD vs scalar mismatch at dim={dim} padded_dim={padded_dim}"
            );
        }
    }
}

#[test]
fn spfresh_rabitq4_fastscan32_recall_at_10_128d_and_384d() {
    for &dim in &[128usize, 384] {
        let num_clusters = 16;
        let per_cluster = 120;
        let total = num_clusters * per_cluster;
        let num_queries = 40;
        let k = 10;

        let mut rng = TestRng::new(0x5242_5134 ^ (dim as u64));
        let mut centers = Vec::with_capacity(num_clusters * dim);
        for _ in 0..num_clusters * dim {
            centers.push(rng.next_normal() * 1.5);
        }

        let ids: Vec<u64> = (0..total as u64).collect();
        let mut vectors = Vec::with_capacity(total * dim);
        for c in 0..num_clusters {
            let center = &centers[c * dim..(c + 1) * dim];
            for _ in 0..per_cluster {
                for &val in center {
                    vectors.push(val + rng.next_normal() * 0.25);
                }
            }
        }

        let mut queries = Vec::with_capacity(num_queries * dim);
        for q in 0..num_queries {
            let center = &centers[(q % num_clusters) * dim..((q % num_clusters) + 1) * dim];
            for &val in center {
                queries.push(val + rng.next_normal() * 0.25);
            }
        }

        let mut truth: Vec<HashSet<u64>> = Vec::with_capacity(num_queries);
        for q in 0..num_queries {
            let query = &queries[q * dim..(q + 1) * dim];
            let mut dists: Vec<(f32, u64)> = (0..total)
                .map(|i| {
                    (
                        simd::l2_squared_f32(query, &vectors[i * dim..(i + 1) * dim]),
                        ids[i],
                    )
                })
                .collect();
            dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            truth.push(dists.into_iter().take(k).map(|(_, id)| id).collect());
        }

        let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
        cfg.raw_encoding = RawEncoding::Float16;
        cfg.max_list_size = 160;
        cfg.min_list_size = 16;
        let (dir, storage) = build_spfresh_index(&ids, &vectors, dim, cfg);
        let mut scratch = SearchScratch::new();

        for oversample in [1usize, 2] {
            let mut total_hits = 0usize;
            for (q, truth_set) in truth.iter().enumerate() {
                let (hits, _) = search_spfresh(
                    &dir,
                    &queries[q * dim..(q + 1) * dim],
                    SearchParams {
                        k,
                        nprobe: 4,
                        oversample,
                    },
                    None,
                    |_| true,
                    |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(hits.len(), k);
                total_hits += hits.iter().filter(|h| truth_set.contains(&h.id)).count();
            }
            let recall = (total_hits as f64) / ((num_queries * k) as f64);
            println!(
                "SPFresh RaBitQ4+FastScan32 dim={dim} oversample={oversample} Recall@10={recall:.4}"
            );
            let min_recall = if oversample == 1 { 0.90 } else { 0.96 };
            assert!(
                recall >= min_recall,
                "SPFresh RaBitQ4 dim={dim} oversample={oversample} Recall@10={recall:.4} < {min_recall:.2}"
            );
        }
    }
}

#[test]
fn fastscan32_microbenchmark_simd_vs_scalar() {
    let mut rng = TestRng::new(0xBEEF_3232);
    for &dim in &[128usize, 384] {
        let padded_dim = FwhtRotator::new(dim, FwhtRotator::default_seed()).padded_dim();
        let mut block = FastScanBlock32::new(padded_dim).unwrap();
        let mut per_vec = vec![0u8; padded_dim / 2];
        for lane in 0..32 {
            for b in &mut per_vec {
                *b = (rng.next_u64() & 0xFF) as u8;
            }
            block.pack_vector(lane, &per_vec).unwrap();
        }
        let rotated_query: Vec<f32> = (0..padded_dim).map(|_| rng.next_normal()).collect();
        let qlut = QueryLut4::from_rotated_query(&rotated_query).unwrap();

        let iters = 2_000usize;
        let mut out_simd = [0u32; 32];
        let mut out_scalar = [0u32; 32];

        let t_simd = std::time::Instant::now();
        let mut sum_simd = 0u64;
        for _ in 0..iters {
            simd::fastscan32_accumulate_blocks(block.as_blocks(), qlut.luts(), &mut out_simd);
            sum_simd = sum_simd.wrapping_add(out_simd[0] as u64);
        }
        let elapsed_simd = t_simd.elapsed();

        let t_scalar = std::time::Instant::now();
        let mut sum_scalar = 0u64;
        for _ in 0..iters {
            simd::fastscan32_lut_blocks_scalar(block.as_blocks(), qlut.luts(), &mut out_scalar);
            sum_scalar = sum_scalar.wrapping_add(out_scalar[0] as u64);
        }
        let elapsed_scalar = t_scalar.elapsed();

        assert_eq!(sum_simd, sum_scalar);
        let simd_ns = elapsed_simd.as_secs_f64() * 1e9 / (iters as f64);
        let scalar_ns = elapsed_scalar.as_secs_f64() * 1e9 / (iters as f64);
        let speedup = scalar_ns / simd_ns.max(1e-9);
        println!(
            "FastScan32 dim={dim} (padded={padded_dim}): simd={simd_ns:.1} ns/block scalar={scalar_ns:.1} ns/block speedup={speedup:.2}x"
        );
    }
}
