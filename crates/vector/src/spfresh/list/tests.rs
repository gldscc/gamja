//! Unit tests for [`PostingList`] append, batch removal, and codec alignment.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use super::super::{SpfreshConfig, VectorRecordId};
use super::{PostingList, PostingListAppendScratch};
use crate::{DistanceMetric, QuantizerKind, RawEncoding};

struct TestRecord {
    id: VectorRecordId,
    version: u64,
    pk_hash: u64,
    vec: Vec<f32>,
}

fn build_list_and_records(
    dim: usize,
    qkind: QuantizerKind,
    raw_enc: RawEncoding,
    count: usize,
) -> (PostingList, HashMap<VectorRecordId, TestRecord>) {
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
    cfg.raw_encoding = raw_enc;
    let centroid: Vec<f32> = (0..dim).map(|d| (d as f32) * 0.05).collect();
    let mut list = PostingList::new(&cfg, 11, 1, centroid);
    let mut records = HashMap::with_capacity(count);
    for i in 0..count {
        let id = 1_000 + i as u64;
        let version = 10 + i as u64;
        let pk_hash = (i as u64).wrapping_mul(0x9E37_79B9);
        let vec: Vec<f32> = (0..dim)
            .map(|d| ((i * 7 + d * 3) as f32 % 17.0) * 0.25 - 1.5)
            .collect();
        list.append_vector(id, version, pk_hash, &vec).unwrap();
        records.insert(
            id,
            TestRecord {
                id,
                version,
                pk_hash,
                vec,
            },
        );
    }
    (list, records)
}

fn assert_list_aligned(list: &PostingList, expected: &HashMap<VectorRecordId, TestRecord>) {
    assert_eq!(list.len(), expected.len());
    assert_eq!(list.record_versions.len(), list.len());
    assert_eq!(list.pk_hashes.len(), list.len());

    let mut cfg = SpfreshConfig::new(list.dim, list.metric, list.quantizer_kind);
    cfg.raw_encoding = list.raw_encoding;
    cfg.rotation_seed = list.rotation_seed;
    let mut reference = PostingList::new(&cfg, list.list_id, list.version, list.centroid.clone());

    let mut seen = HashSet::new();
    let mut extracted = vec![0.0f32; list.dim];
    for (slot, &id) in list.record_ids.iter().enumerate() {
        assert!(seen.insert(id), "duplicate id {id}");
        let rec = expected.get(&id).expect("unexpected surviving record id");
        assert_eq!(list.record_versions[slot], rec.version);
        assert_eq!(list.pk_hashes[slot], rec.pk_hash);
        list.extract_raw_f32(slot, &mut extracted).unwrap();
        match list.raw_encoding {
            RawEncoding::Float32 => assert_eq!(extracted, rec.vec),
            RawEncoding::Float16 => {
                for (&got, &orig) in extracted.iter().zip(&rec.vec) {
                    assert!((got - orig).abs() < 0.02);
                }
            }
        }
        reference
            .append_vector(rec.id, rec.version, rec.pk_hash, &rec.vec)
            .unwrap();
    }
    assert_eq!(seen.len(), expected.len());

    assert_eq!(list.raw_vecs, reference.raw_vecs);
    assert_eq!(list.rabitq4_metas, reference.rabitq4_metas);
    assert_eq!(list.rabitq1_codes, reference.rabitq1_codes);
    assert_eq!(list.std_codes, reference.std_codes);
    assert_eq!(list.std_metas, reference.std_metas);
    assert_eq!(list.packed_fastscan.len(), reference.packed_fastscan.len());
    for (got_blk, ref_blk) in list
        .packed_fastscan
        .iter()
        .zip(reference.packed_fastscan.iter())
    {
        assert_eq!(got_blk.as_blocks(), ref_blk.as_blocks());
    }

    // Verify GJSPFR01 encode/decode roundtrip preserves exact payload & derived bitplanes.
    let encoded = list.encode().unwrap();
    let decoded = PostingList::decode(&encoded).unwrap();
    assert_eq!(decoded.record_ids, list.record_ids);
    assert_eq!(decoded.rabitq1_codes, list.rabitq1_codes);
    assert_eq!(decoded.raw_vecs, list.raw_vecs);
}

#[test]
fn remove_record_discard_matches_expected_payloads() {
    for qkind in [
        QuantizerKind::RaBitQ4,
        QuantizerKind::Int8Scalar,
        QuantizerKind::Float16,
        QuantizerKind::Float32,
    ] {
        for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
            let (mut list, mut expected) = build_list_and_records(32, qkind, raw_enc, 35);
            let v0 = list.version;
            assert!(!list.remove_record_discard(999_999));
            assert_eq!(list.version, v0);

            for victim in [1_000u64, 1_015, 1_034, 1_033, 1_032] {
                assert!(list.remove_record_discard(victim));
                expected.remove(&victim);
            }
            assert!(!list.remove_record_discard(1_000));
            assert_eq!(list.version, v0 + 5);
            assert_list_aligned(&list, &expected);
        }
    }
}

#[test]
fn remove_records_batch_handles_edge_cases_and_aligns_payloads() {
    for qkind in [
        QuantizerKind::RaBitQ4,
        QuantizerKind::Int8Scalar,
        QuantizerKind::Float16,
        QuantizerKind::Float32,
    ] {
        for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
            // 1. Empty list and empty/non-existent batch inputs.
            let (mut empty_list, _) = build_list_and_records(32, qkind, raw_enc, 0);
            let empty_ver = empty_list.version;
            assert_eq!(empty_list.remove_records_batch(&[]), 0);
            assert_eq!(empty_list.remove_records_batch(&[1, 2, 3]), 0);
            assert_eq!(empty_list.version, empty_ver);

            // 2. Multi-block list (70 vectors = 3 FastScan32 blocks).
            let (mut list, mut expected) = build_list_and_records(32, qkind, raw_enc, 70);
            let v0 = list.version;
            assert_eq!(list.remove_records_batch(&[]), 0);
            assert_eq!(list.remove_records_batch(&[888_888, 999_999]), 0);
            assert_eq!(list.version, v0);

            // Single-item batch fast path.
            assert_eq!(list.remove_records_batch(&[1_069]), 1);
            expected.remove(&1_069);
            assert_list_aligned(&list, &expected);

            // Multi-item batch with duplicates, non-existent IDs, head, block boundaries, and tail.
            let batch = vec![
                1_000, 1_000, // duplicate head
                1_005, 1_031, 1_032, 1_033, // across block 0 -> 1 boundary
                1_063, 1_064, 1_067, 1_068, // tail / block 2 boundary
                777_777, 1_005, // non-existent + repeated
            ];
            let removed = list.remove_records_batch(&batch);
            assert_eq!(removed, 9);
            for id in [
                1_000, 1_005, 1_031, 1_032, 1_033, 1_063, 1_064, 1_067, 1_068,
            ] {
                expected.remove(&id);
            }
            assert_list_aligned(&list, &expected);

            // Remove remaining records all at once (with extra non-existent IDs).
            let mut all_remaining: Vec<VectorRecordId> = expected.keys().copied().collect();
            all_remaining.sort_unstable();
            all_remaining.push(555_555);
            let removed_rest = list.remove_records_batch(&all_remaining);
            assert_eq!(removed_rest, expected.len());
            expected.clear();
            assert!(list.is_empty());
            assert!(list.raw_vecs.is_empty());
            assert!(list.packed_fastscan.is_empty());
            assert!(list.rabitq4_metas.is_empty());
            assert!(list.rabitq1_codes.is_empty());
            assert!(list.std_codes.is_empty());
            assert!(list.std_metas.is_empty());
            assert_list_aligned(&list, &expected);
        }
    }
}

#[test]
fn append_vector_with_scratch_matches_append_vector_byte_for_byte() {
    let mut scratch = PostingListAppendScratch::new();
    let configs = [
        (
            7usize,
            0x1111_u64,
            QuantizerKind::RaBitQ4,
            RawEncoding::Float32,
        ),
        (32, 0x2222_u64, QuantizerKind::RaBitQ4, RawEncoding::Float16),
        (64, 0x3333_u64, QuantizerKind::RaBitQ4, RawEncoding::Float32),
        (
            130,
            0x4444_u64,
            QuantizerKind::RaBitQ4,
            RawEncoding::Float16,
        ),
        (
            32,
            0x2222_u64,
            QuantizerKind::Int8Scalar,
            RawEncoding::Float32,
        ),
        (32, 0x2222_u64, QuantizerKind::Float16, RawEncoding::Float16),
        (32, 0x2222_u64, QuantizerKind::Float32, RawEncoding::Float32),
    ];

    for (case_idx, &(dim, seed, qkind, raw_enc)) in configs.iter().enumerate() {
        let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
        cfg.raw_encoding = raw_enc;
        cfg.rotation_seed = seed;

        let centroid: Vec<f32> = (0..dim).map(|d| (d as f32) * 0.03 - 0.5).collect();
        let mut list_ref = PostingList::new(&cfg, 100 + case_idx as u32, 1, centroid.clone());
        let mut list_scratch = PostingList::new(&cfg, 100 + case_idx as u32, 1, centroid.clone());

        let count = if qkind == QuantizerKind::RaBitQ4 {
            40
        } else {
            12
        };
        for i in 0..count {
            let id = 5_000 + (case_idx as u64) * 100 + i as u64;
            let ver = 1 + i as u64;
            let pk_hash = id.wrapping_mul(0x9E37_79B9);
            let vec = if i == 0 {
                // Zero-residual edge case.
                centroid.clone()
            } else {
                (0..dim)
                    .map(|d| ((i * 11 + d * 5 + case_idx) as f32 % 19.0) * 0.25 - 2.0)
                    .collect()
            };

            list_ref.append_vector(id, ver, pk_hash, &vec).unwrap();
            list_scratch
                .append_vector_with_scratch(id, ver, pk_hash, &vec, &mut scratch)
                .unwrap();
        }

        assert_eq!(list_scratch.version, list_ref.version);
        assert_eq!(list_scratch.record_ids, list_ref.record_ids);
        assert_eq!(list_scratch.record_versions, list_ref.record_versions);
        assert_eq!(list_scratch.pk_hashes, list_ref.pk_hashes);
        assert_eq!(list_scratch.raw_vecs, list_ref.raw_vecs);
        assert_eq!(list_scratch.rabitq4_metas, list_ref.rabitq4_metas);
        assert_eq!(list_scratch.rabitq1_codes, list_ref.rabitq1_codes);
        assert_eq!(list_scratch.std_codes, list_ref.std_codes);
        assert_eq!(list_scratch.std_metas, list_ref.std_metas);
        assert_eq!(
            list_scratch.packed_fastscan.len(),
            list_ref.packed_fastscan.len()
        );
        for (got_blk, ref_blk) in list_scratch
            .packed_fastscan
            .iter()
            .zip(list_ref.packed_fastscan.iter())
        {
            assert_eq!(got_blk.as_blocks(), ref_blk.as_blocks());
        }
        assert_eq!(list_scratch.encode().unwrap(), list_ref.encode().unwrap());

        // Dimension mismatch fails cleanly without mutating the list.
        let bad_vec = vec![0.0f32; dim + 1];
        let prev_len = list_scratch.len();
        assert!(
            list_scratch
                .append_vector_with_scratch(99_999, 1, 1, &bad_vec, &mut scratch)
                .is_err()
        );
        assert_eq!(list_scratch.len(), prev_len);
    }
}
