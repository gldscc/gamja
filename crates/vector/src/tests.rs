#![forbid(unsafe_code)]

use std::{collections::HashSet, sync::Arc};

use crate::{
    BytesSegmentSource, DistanceMetric, Error, FastScanBlock32, FileSegmentSource,
    Float16Quantizer, Float32Quantizer, Int8ScalarQuantizer, KmeansConfig, PAGE_SIZE, Quantizer,
    QuantizerKind, QueryLut4, RaBitQ4Quantizer, RawEncoding, SEGMENT_MAGIC, SearchParams,
    SearchScratch, Segment, SegmentBuildConfig, SegmentBuilder,
    f16::{f16_to_f32, f32_to_f16},
    fwht::FwhtRotator,
    kmeans::train_kmeans,
    simd,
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

    // Subnormal f16 roundtrip + exhaustive 16-bit pattern roundtrip.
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

    // Float32 exact roundtrip
    let q32 = Float32Quantizer::new(dim);
    let mut code = vec![0u8; q32.code_bytes()];
    let mut meta = vec![0u8; q32.meta_bytes()];
    q32.encode(&vec_a, &mut code, &mut meta).unwrap();
    let mut decoded = vec![0.0f32; dim];
    q32.decode(&code, &meta, &mut decoded).unwrap();
    assert_eq!(decoded, vec_a);

    // Float16 roundtrip accuracy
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

    // Int8Scalar compression & scoring parity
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

    // RaBitQ4 4-bit FWHT rotation compression, decode roundtrip, & asymmetric estimation accuracy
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
fn segment_page_alignment_corruption_truncation_and_file_source() {
    let dim = 64;
    let n = 120;
    let mut rng = TestRng::new(999);
    let ids: Vec<u64> = (100..100 + n as u64).collect();
    let vecs: Vec<f32> = (0..n * dim).map(|_| rng.next_normal()).collect();

    let cfg = SegmentBuildConfig {
        metric: DistanceMetric::L2,
        quantizer_kind: QuantizerKind::Int8Scalar,
        raw_encoding: RawEncoding::Float16,
        nlist: 6,
        kmeans_iters: 12,
        seed: 11,
    };
    let bytes = SegmentBuilder::build_bytes(&ids, &vecs, dim, cfg).unwrap();
    assert_eq!(&bytes[0..8], &SEGMENT_MAGIC);
    assert_eq!(bytes.len() % PAGE_SIZE, 0);

    let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes.clone()))).unwrap();
    let h = seg.header();
    for sec in [
        h.centroids,
        h.posting_dir,
        h.codes,
        h.metadata,
        h.raw_vectors,
    ] {
        assert_eq!(
            sec.offset % (PAGE_SIZE as u64),
            0,
            "section not 4 KiB aligned"
        );
    }

    // Bad magic rejected fail-closed.
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        Segment::open(Arc::new(BytesSegmentSource::from_vec(bad_magic))),
        Err(Error::Corruption(_))
    ));

    // Truncated header and truncated body rejected fail-closed.
    assert!(matches!(
        Segment::open(Arc::new(BytesSegmentSource::from_vec(
            bytes[..1024].to_vec()
        ))),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        Segment::open(Arc::new(BytesSegmentSource::from_vec(
            bytes[..bytes.len() - 7].to_vec()
        ))),
        Err(Error::Corruption(_))
    ));

    // Corrupt a single byte in every section + header.
    let offsets_to_corrupt = [
        20usize, // header
        h.centroids.offset as usize,
        h.posting_dir.offset as usize,
        h.codes.offset as usize,
        h.metadata.offset as usize,
        h.raw_vectors.offset as usize,
    ];
    for off in offsets_to_corrupt {
        let mut tampered = bytes.clone();
        tampered[off] ^= 0x01;
        assert!(
            matches!(
                Segment::open(Arc::new(BytesSegmentSource::from_vec(tampered))),
                Err(Error::Corruption(_))
            ),
            "corruption at offset {off} was not rejected"
        );
    }

    // FileSegmentSource roundtrip via tempfile.
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut tmp.as_file(), &bytes).unwrap();
    let file_src = Arc::new(FileSegmentSource::open(tmp.reopen().unwrap()).unwrap());
    let file_seg = Segment::open(file_src).unwrap();
    let hits = file_seg
        .search(
            &vecs[0..dim],
            SearchParams {
                k: 5,
                nprobe: 3,
                oversample: 4,
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 5);
    assert_eq!(hits[0].id, ids[0]);
}

#[test]
fn search_scratch_reuse_and_memory_budget_enforcement() {
    let dim = 64;
    let n = 150;
    let mut rng = TestRng::new(2026);
    let ids: Vec<u64> = (0..n as u64).collect();
    let vecs: Vec<f32> = (0..n * dim).map(|_| rng.next_normal()).collect();
    let bytes = SegmentBuilder::build_bytes(
        &ids,
        &vecs,
        dim,
        SegmentBuildConfig::new(DistanceMetric::L2, QuantizerKind::Int8Scalar, 8),
    )
    .unwrap();
    let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes))).unwrap();

    // Tight budget fails cleanly with ResourceExhausted.
    let mut tight_scratch = SearchScratch::new();
    let mut used = 0usize;
    let err = seg
        .search_with_scratch(
            &vecs[0..dim],
            SearchParams::new(10, 4),
            &mut tight_scratch,
            |delta| {
                if used + delta > 256 {
                    return Err(Error::ResourceExhausted("budget exceeded".into()));
                }
                used += delta;
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));

    // Warmup across all clusters, then verify subsequent queries trigger zero extra reservations.
    let mut scratch = SearchScratch::new();
    let mut total_reserved = 0usize;
    let params = SearchParams {
        k: 10,
        nprobe: 8,
        oversample: 4,
    };
    let _ = seg
        .search_with_scratch(&vecs[0..dim], params, &mut scratch, |delta| {
            total_reserved += delta;
            Ok(())
        })
        .unwrap();
    assert!(total_reserved > 0);

    let mut post_warmup_reservations = 0usize;
    for q in 1..10 {
        let hits = seg
            .search_with_scratch(
                &vecs[q * dim..(q + 1) * dim],
                params,
                &mut scratch,
                |delta| {
                    post_warmup_reservations += delta;
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(hits.len(), 10);
    }
    assert_eq!(
        post_warmup_reservations, 0,
        "expected zero per-query scratch growth after warmup"
    );
}

#[test]
fn bounded_topk_recall_at_10_across_all_quantizers() {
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

    // Ground-truth exact top-10 per query.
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
        let cfg = SegmentBuildConfig {
            metric: DistanceMetric::L2,
            quantizer_kind: kind,
            raw_encoding: raw_enc,
            nlist: num_clusters,
            kmeans_iters: 20,
            seed: 1234,
        };
        let bytes = SegmentBuilder::build_bytes(&ids, &vectors, dim, cfg).unwrap();
        let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes))).unwrap();
        let mut scratch = SearchScratch::new();
        let mut total_hits = 0usize;

        for (q, truth_set) in truth.iter().enumerate() {
            let query = &queries[q * dim..(q + 1) * dim];
            let hits = seg
                .search_with_scratch(
                    query,
                    SearchParams {
                        k,
                        nprobe,
                        oversample,
                    },
                    &mut scratch,
                    |_| Ok(()),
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
            "Recall@10 for {kind:?} was {recall:.4}, expected >= {min_recall:.2}"
        );
    }
}

#[test]
fn cosine_and_dot_metrics_search_accuracy_for_quantizers() {
    let dim = 128;
    let total = 400;
    let num_queries = 20;
    let k = 10;
    let mut rng = TestRng::new(0x55aa_1234);
    let ids: Vec<u64> = (0..total as u64).collect();
    let vectors: Vec<f32> = (0..total * dim).map(|_| rng.next_normal()).collect();
    let queries: Vec<f32> = (0..num_queries * dim).map(|_| rng.next_normal()).collect();

    for metric in [DistanceMetric::Cosine, DistanceMetric::Dot] {
        let mut truth: Vec<HashSet<u64>> = Vec::with_capacity(num_queries);
        for q in 0..num_queries {
            let query = &queries[q * dim..(q + 1) * dim];
            let mut dists: Vec<(f32, u64)> = (0..total)
                .map(|i| {
                    (
                        metric.distance(query, &vectors[i * dim..(i + 1) * dim]),
                        ids[i],
                    )
                })
                .collect();
            dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            truth.push(dists.into_iter().take(k).map(|(_, id)| id).collect());
        }

        for kind in [QuantizerKind::Int8Scalar, QuantizerKind::RaBitQ4] {
            let cfg = SegmentBuildConfig {
                metric,
                quantizer_kind: kind,
                raw_encoding: RawEncoding::Float32,
                nlist: 8,
                kmeans_iters: 15,
                seed: 77,
            };
            let bytes = SegmentBuilder::build_bytes(&ids, &vectors, dim, cfg).unwrap();
            let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes))).unwrap();
            let mut total_hits = 0usize;
            for (q, truth_set) in truth.iter().enumerate() {
                let hits = seg
                    .search(
                        &queries[q * dim..(q + 1) * dim],
                        SearchParams {
                            k,
                            nprobe: 8,
                            oversample: 2,
                        },
                    )
                    .unwrap();
                assert_eq!(hits.len(), k);
                total_hits += hits.iter().filter(|h| truth_set.contains(&h.id)).count();
            }
            let recall = (total_hits as f64) / ((num_queries * k) as f64);
            assert!(
                recall >= 0.95,
                "metric={metric:?} kind={kind:?} recall={recall:.4} expected >= 0.95"
            );
        }
    }
}

#[test]
fn filtered_rabitq4_matches_unfiltered_residual_recall() {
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
        let cfg = SegmentBuildConfig {
            metric,
            quantizer_kind: QuantizerKind::RaBitQ4,
            raw_encoding: RawEncoding::Float32,
            nlist: 8,
            kmeans_iters: 15,
            seed: 42,
        };
        let bytes = SegmentBuilder::build_bytes(&ids, &vectors, dim, cfg).unwrap();
        let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes))).unwrap();

        let allowed_ids: HashSet<u64> = ids.iter().copied().filter(|id| id % 2 == 0).collect();
        let all_lists: Vec<u32> = (0..seg.header().nlist).collect();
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

            let hits = seg
                .search_filtered_with_scratch(
                    query,
                    SearchParams {
                        k,
                        nprobe: 8,
                        oversample: 2,
                    },
                    Some(&all_lists),
                    |id| allowed_ids.contains(&id),
                    &mut scratch,
                    |_| Ok(()),
                )
                .unwrap();
            assert_eq!(hits.len(), k);
            assert!(hits.iter().all(|h| allowed_ids.contains(&h.id)));
            filtered_hits += hits.iter().filter(|h| truth_set.contains(&h.id)).count();
        }
        let recall = (filtered_hits as f64) / ((num_queries * k) as f64);
        assert!(
            recall >= 0.95,
            "filtered RaBitQ4 metric={metric:?} recall={recall:.4} expected >= 0.95"
        );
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
            simd::fastscan32_accumulate(block.as_bytes(), qlut.luts(), &mut out_simd);
            simd::fastscan32_lut_scalar(block.as_bytes(), qlut.luts(), &mut out_scalar);
            assert_eq!(
                out_simd, out_scalar,
                "FastScan32 SIMD vs scalar mismatch at dim={dim} padded_dim={padded_dim}"
            );
        }
    }
}

#[test]
fn rabitq4_fastscan32_recall_at_10_128d_and_384d() {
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

        let cfg = SegmentBuildConfig {
            metric: DistanceMetric::L2,
            quantizer_kind: QuantizerKind::RaBitQ4,
            raw_encoding: RawEncoding::Float16,
            nlist: num_clusters,
            kmeans_iters: 20,
            seed: 0x10A2,
        };
        let bytes = SegmentBuilder::build_bytes(&ids, &vectors, dim, cfg).unwrap();
        let seg = Segment::open(Arc::new(BytesSegmentSource::from_vec(bytes))).unwrap();
        let mut scratch = SearchScratch::new();

        for oversample in [1usize, 2] {
            let mut total_hits = 0usize;
            for (q, truth_set) in truth.iter().enumerate() {
                let hits = seg
                    .search_with_scratch(
                        &queries[q * dim..(q + 1) * dim],
                        SearchParams {
                            k,
                            nprobe: 4,
                            oversample,
                        },
                        &mut scratch,
                        |_| Ok(()),
                    )
                    .unwrap();
                assert_eq!(hits.len(), k);
                total_hits += hits.iter().filter(|h| truth_set.contains(&h.id)).count();
            }
            let recall = (total_hits as f64) / ((num_queries * k) as f64);
            println!("RaBitQ4+FastScan32 dim={dim} oversample={oversample} Recall@10={recall:.4}");
            let min_recall = if oversample == 1 { 0.90 } else { 0.96 };
            assert!(
                recall >= min_recall,
                "RaBitQ4 dim={dim} oversample={oversample} Recall@10={recall:.4} < {min_recall:.2}"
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
            simd::fastscan32_accumulate(block.as_bytes(), qlut.luts(), &mut out_simd);
            sum_simd = sum_simd.wrapping_add(out_simd[0] as u64);
        }
        let elapsed_simd = t_simd.elapsed();

        let t_scalar = std::time::Instant::now();
        let mut sum_scalar = 0u64;
        for _ in 0..iters {
            simd::fastscan32_lut_scalar(block.as_bytes(), qlut.luts(), &mut out_scalar);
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
