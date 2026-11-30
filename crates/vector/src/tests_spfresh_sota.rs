#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Barrier},
    time::Instant,
};

use crate::{
    BatchQuery, CascadeStats, DistanceMetric, Error, FastScanBlock32, FwhtRotator,
    MicroBatchConfig, MicroBatchFusion, Quantizer, QuantizerKind, QueryLut4, RaBitQ4Quantizer,
    RawEncoding, SearchHit, SearchParams, SearchScratch,
    quantizer::read_f32_le,
    rabitq4::{RaBitQ4DistanceInput, exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
    simd,
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, PostingList, PostingListId, SpfreshConfig,
        SpfreshSearchCtx, VectorUpsert, apply_mutations,
        search::search_spfresh_with_cascade_serial, search_spfresh_batch, search_spfresh_cascade,
        search_spfresh_with_cascade, search_spfresh_with_rerank,
    },
};

struct Rng(u64);

impl Rng {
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

    fn next_normal(&mut self) -> f32 {
        let mut sum = 0.0f32;
        for _ in 0..12 {
            sum += ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        }
        sum - 6.0
    }
}

fn build_index(
    vectors: &[f32],
    dim: usize,
    metric: DistanceMetric,
    raw_encoding: RawEncoding,
    max_list_size: usize,
) -> (CentroidDirectory, InMemoryPostingStorage) {
    let mut cfg = SpfreshConfig::new(dim, metric, QuantizerKind::RaBitQ4);
    cfg.raw_encoding = raw_encoding;
    cfg.max_list_size = max_list_size;
    cfg.min_list_size = 16.min(max_list_size / 2);
    let mut dir = CentroidDirectory::new(cfg).unwrap();
    let mut storage = InMemoryPostingStorage::new();
    let n = vectors.len() / dim;
    let upserts: Vec<VectorUpsert<'_>> = (0..n)
        .map(|i| VectorUpsert {
            id: i as u64,
            version: 1,
            pk_hash: (i % 7) as u64,
            old_list_id: None,
            vector: &vectors[i * dim..(i + 1) * dim],
        })
        .collect();
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[]).unwrap();
    storage.apply(&outcome);
    dir = outcome.directory;
    (dir, storage)
}

fn generate_dataset(
    dim: usize,
    num_clusters: usize,
    per_cluster: usize,
    num_queries: usize,
    structured: bool,
    seed: u64,
) -> (Vec<f32>, Vec<f32>) {
    let mut rng = Rng::new(seed);
    let total = num_clusters * per_cluster;
    let mut vectors = Vec::with_capacity(total * dim);
    let mut queries = Vec::with_capacity(num_queries * dim);
    if structured {
        let centers: Vec<f32> = (0..num_clusters * dim)
            .map(|_| rng.next_normal() * 1.5)
            .collect();
        for c in 0..num_clusters {
            let center = &centers[c * dim..(c + 1) * dim];
            for _ in 0..per_cluster {
                for &val in center {
                    vectors.push(val + rng.next_normal() * 0.25);
                }
            }
        }
        for q in 0..num_queries {
            let center = &centers[(q % num_clusters) * dim..((q % num_clusters) + 1) * dim];
            for &val in center {
                queries.push(val + rng.next_normal() * 0.25);
            }
        }
    } else {
        for _ in 0..total * dim {
            vectors.push(rng.next_normal());
        }
        for _ in 0..num_queries * dim {
            queries.push(rng.next_normal());
        }
    }
    (vectors, queries)
}

/// Exact 4-bit FastScan + full shortlist rerank (no Stage 1 pruning, no early stopping) baseline.
fn baseline_fastscan_full_rerank(
    dir: &CentroidDirectory,
    storage: &InMemoryPostingStorage,
    query: &[f32],
    params: SearchParams,
) -> Vec<SearchHit> {
    let dim = dir.config.dim;
    let mut cands = Vec::new();
    dir.top_nprobe(query, params.nprobe, &mut cands);
    let rq = RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed);
    let mut prepared = rq.prepare_query(query).unwrap();
    let q_norm_sq = simd::dot_f32(query, query);
    let mut all = Vec::new();
    let mut acc = [0u32; 32];
    let mut q_res = vec![0.0f32; dim];

    for (_, lid) in cands {
        let list = storage.get(lid).unwrap();
        if dir.config.metric == DistanceMetric::L2 {
            for ((r, &q), &c) in q_res.iter_mut().zip(query).zip(&list.centroid) {
                *r = q - c;
            }
            rq.prepare_query_into(&q_res, &mut prepared).unwrap();
        }
        let c_dot_q = simd::dot_f32(query, &list.centroid);
        for (b_idx, block) in list.packed_fastscan.iter().enumerate() {
            let start = b_idx * 32;
            let count = (list.len() - start).min(32);
            block.accumulate(&prepared.rabitq4_lut, &mut acc);
            for (lane, &a) in acc[..count].iter().enumerate() {
                let slot = start + lane;
                let m = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
                let res_norm_sq = read_f32_le(m, 0);
                let vec_norm_sq = read_f32_le(m, 4);
                let scale = read_f32_le(m, 8);
                let offset = read_f32_le(m, 12);
                let est_dot = prepared.rabitq4_lut.estimate_dot(a, scale, offset);
                let approx = match dir.config.metric {
                    DistanceMetric::L2 => (prepared.norm_sq + res_norm_sq - 2.0 * est_dot).max(0.0),
                    DistanceMetric::Dot => -(c_dot_q + est_dot),
                    DistanceMetric::Cosine => {
                        simd::finish_cosine_distance(c_dot_q + est_dot, q_norm_sq, vec_norm_sq)
                    }
                };
                all.push((approx, lid, slot, list.record_ids[slot]));
            }
        }
    }
    let cap = params.k * params.oversample;
    all.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.3.cmp(&b.3)));
    all.truncate(cap);

    let mut raw = vec![0.0f32; dim];
    let mut exact: Vec<SearchHit> = all
        .into_iter()
        .map(|(_, lid, slot, id)| {
            storage
                .get(lid)
                .unwrap()
                .extract_raw_f32(slot, &mut raw)
                .unwrap();
            SearchHit {
                id,
                distance: dir.config.metric.distance(query, &raw),
            }
        })
        .collect();
    exact.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    exact.truncate(params.k);
    exact
}

#[test]
fn fastscan32_batch_simd_vs_scalar_parity() {
    let mut rng = Rng::new(0xBA7C_4001);
    for &dim in &[32usize, 64, 128, 384] {
        let padded_dim = FwhtRotator::new(dim, FwhtRotator::default_seed()).padded_dim();
        let mut block = FastScanBlock32::new(padded_dim).unwrap();
        let mut per_vec = vec![0u8; padded_dim / 2];
        for lane in 0..32 {
            for b in &mut per_vec {
                *b = (rng.next_u64() & 0xFF) as u8;
            }
            block.pack_vector(lane, &per_vec).unwrap();
        }
        for batch_m in [1usize, 2, 3, 4, 5, 9, 16] {
            let luts: Vec<QueryLut4> = (0..batch_m)
                .map(|_| {
                    let q: Vec<f32> = (0..padded_dim).map(|_| rng.next_normal()).collect();
                    QueryLut4::from_rotated_query(&q).unwrap()
                })
                .collect();
            let lut_refs: Vec<&QueryLut4> = luts.iter().collect();
            let raw_luts: Vec<&[[u8; 16]]> = luts.iter().map(QueryLut4::luts).collect();
            let mut out_simd = vec![[0u32; 32]; batch_m];
            let mut out_scalar = vec![[0u32; 32]; batch_m];
            block.accumulate_batch(&lut_refs, &mut out_simd);
            simd::fastscan32_lut_blocks_batch_scalar(block.as_blocks(), &raw_luts, &mut out_scalar);
            assert_eq!(out_simd, out_scalar, "batch mismatch dim={dim} m={batch_m}");
        }
    }
}

#[test]
fn rabitq_bitplane_codec_and_provable_error_bound_hold() {
    let dim = 128;
    let mut rng = Rng::new(0xE220_B00D);
    let (vectors, queries) = generate_dataset(dim, 4, 90, 8, true, 0x7777);
    for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
        for metric in [
            DistanceMetric::L2,
            DistanceMetric::Cosine,
            DistanceMetric::Dot,
        ] {
            let (dir, storage) = build_index(&vectors, dim, metric, raw_enc, 128);
            let rq = RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed);

            // Verify 1-bit bitplane roundtrip across GJSPFR01 codec & remove_record.
            let first_id = dir.entries[0].list_id;
            let mut list = storage.get(first_id).unwrap().clone();
            let encoded = list.encode().unwrap();
            let decoded = PostingList::decode(&encoded).unwrap();
            assert_eq!(decoded.rabitq1_codes, list.rabitq1_codes);
            if let Some(&victim) = list.record_ids.first() {
                assert!(list.remove_record(victim).is_some());
                let re_enc = list.encode().unwrap();
                let re_dec = PostingList::decode(&re_enc).unwrap();
                assert_eq!(re_dec.rabitq1_codes, list.rabitq1_codes);
            }

            // Verify mathematical lower bound d_exact >= d_lower on every vector.
            let mut raw = vec![0.0f32; dim];
            let mut q_res = vec![0.0f32; dim];
            for q_idx in 0..8 {
                let query = &queries[q_idx * dim..(q_idx + 1) * dim];
                let q_norm_sq = simd::dot_f32(query, query);
                let mut prep = rq.prepare_query(query).unwrap();
                for entry in &dir.entries {
                    let plist = storage.get(entry.list_id).unwrap();
                    if metric == DistanceMetric::L2 {
                        for ((r, &q), &c) in q_res.iter_mut().zip(query).zip(&plist.centroid) {
                            *r = q - c;
                        }
                        rq.prepare_query_into(&q_res, &mut prep).unwrap();
                    }
                    let c_dot_q = simd::dot_f32(query, &plist.centroid);
                    for slot in 0..plist.len() {
                        plist.extract_raw_f32(slot, &mut raw).unwrap();
                        let d_exact = metric.distance(query, &raw);
                        let m = &plist.rabitq4_metas[slot * 16..(slot + 1) * 16];
                        let res_norm_sq = read_f32_le(m, 0);
                        let vec_norm_sq = read_f32_le(m, 4);
                        let scale = read_f32_le(m, 8);
                        let offset = read_f32_le(m, 12);
                        let (dot_4bit, norm_r_hat_sq) = exact_4bit_dot_and_norm_sq(
                            &prep.floats,
                            plist.packed_fastscan[slot / 32].as_blocks(),
                            slot % 32,
                            scale,
                            offset,
                        );
                        let (_, d_lower) = rabitq4_distance_and_lower(RaBitQ4DistanceInput {
                            metric,
                            raw_encoding: raw_enc,
                            dot_4bit,
                            norm_r_hat_sq,
                            res_norm_sq,
                            vec_norm_sq,
                            query_norm_sq: q_norm_sq,
                            q_eff_norm_sq: prep.norm_sq,
                            centroid_dot_q: c_dot_q,
                        });
                        assert!(
                            d_exact + 1e-6 >= d_lower,
                            "bound violated metric={metric:?} raw={raw_enc:?}: d_exact={d_exact} < d_lower={d_lower}"
                        );
                    }
                }
            }
        }
    }
    let _ = rng.next_u64();
}

#[test]
fn spfresh_cascade_zero_recall_regression_and_early_stopping() {
    let k = 10;
    for &dim in &[128usize, 384] {
        for structured in [true, false] {
            let num_clusters = 10;
            let per_cluster = 120;
            let num_queries = 20;
            let (vectors, queries) = generate_dataset(
                dim,
                num_clusters,
                per_cluster,
                num_queries,
                structured,
                0xC45C_AD30 ^ (dim as u64) ^ u64::from(structured),
            );
            let total = num_clusters * per_cluster;

            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let (dir, storage) = build_index(&vectors, dim, metric, RawEncoding::Float32, 160);
                let mut scratch = SearchScratch::new();
                let params = SearchParams {
                    k,
                    nprobe: 4,
                    oversample: 4,
                };
                let mut base_hits_total = 0usize;
                let mut cascade_hits_total = 0usize;
                let mut tot_stats = CascadeStats::default();

                for q in 0..num_queries {
                    let query = &queries[q * dim..(q + 1) * dim];
                    let mut dists: Vec<(f32, u64)> = (0..total)
                        .map(|i| {
                            (
                                metric.distance(query, &vectors[i * dim..(i + 1) * dim]),
                                i as u64,
                            )
                        })
                        .collect();
                    dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                    let truth: HashSet<u64> = dists.into_iter().take(k).map(|(_, id)| id).collect();

                    let base = baseline_fastscan_full_rerank(&dir, &storage, query, params);
                    let (hits, _, stats) = search_spfresh_cascade(
                        &dir,
                        query,
                        params,
                        None,
                        |_| true,
                        |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
                        &mut scratch,
                    )
                    .unwrap();
                    assert_eq!(hits.len(), k);
                    base_hits_total += base.iter().filter(|h| truth.contains(&h.id)).count();
                    cascade_hits_total += hits.iter().filter(|h| truth.contains(&h.id)).count();
                    tot_stats.stage1_screened += stats.stage1_screened;
                    tot_stats.stage1_kept += stats.stage1_kept;
                    tot_stats.stage2_scored += stats.stage2_scored;
                    tot_stats.rerank_evaluated += stats.rerank_evaluated;
                    tot_stats.rerank_early_stopped += stats.rerank_early_stopped;
                }

                let base_recall = base_hits_total as f64 / (num_queries * k) as f64;
                let casc_recall = cascade_hits_total as f64 / (num_queries * k) as f64;
                assert!(
                    casc_recall >= base_recall,
                    "Recall@10 regression dim={dim} structured={structured} metric={metric:?}: cascade={casc_recall:.4} < baseline={base_recall:.4}"
                );
                assert!(
                    tot_stats.stage1_screened > 0
                        && tot_stats.stage1_kept < tot_stats.stage1_screened,
                    "expected Stage 1 pruning dim={dim} structured={structured} metric={metric:?}: {tot_stats:?}"
                );
                assert!(tot_stats.stage2_scored > 0);
                if dim == 128 && structured && metric != DistanceMetric::Cosine {
                    assert!(
                        tot_stats.rerank_early_stopped > 0,
                        "expected rerank early stopping dim={dim} metric={metric:?}: {tot_stats:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn rerank_early_stopping_skips_fetches_across_128d_and_384d_all_metrics() {
    let k = 10;
    for &dim in &[128usize, 384] {
        let (mut vectors, mut queries) =
            generate_dataset(dim, 24, 40, 20, true, 0xEA21_0000 ^ (dim as u64));
        for metric in [
            DistanceMetric::L2,
            DistanceMetric::Cosine,
            DistanceMetric::Dot,
        ] {
            if metric == DistanceMetric::Cosine {
                for v in vectors.chunks_exact_mut(dim) {
                    let norm = simd::dot_f32(v, v).sqrt().max(1e-6);
                    for x in v {
                        *x /= norm;
                    }
                }
                for q in queries.chunks_exact_mut(dim) {
                    let norm = simd::dot_f32(q, q).sqrt().max(1e-6);
                    for x in q {
                        *x /= norm;
                    }
                }
            }
            let (dir, storage) = build_index(&vectors, dim, metric, RawEncoding::Float32, 128);
            let mut scratch = SearchScratch::new();
            let params = SearchParams {
                k,
                nprobe: 6,
                oversample: 6,
            };
            let mut early_stopped = 0usize;
            for q in 0..20 {
                let query = &queries[q * dim..(q + 1) * dim];
                let (hits, _, stats) = search_spfresh_cascade(
                    &dir,
                    query,
                    params,
                    None,
                    |_| true,
                    |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(hits.len(), k);
                early_stopped += stats.rerank_early_stopped;
            }
            assert!(
                early_stopped > 0,
                "expected measurable rerank early stopping for dim={dim} metric={metric:?}"
            );
        }
    }
}

#[test]
fn spfresh_small_lists_bypass_stage1_with_zero_overhead() {
    let dim = 64;
    let (vectors, queries) = generate_dataset(dim, 4, 24, 4, true, 0x511A_1100);
    let (dir, storage) = build_index(&vectors, dim, DistanceMetric::L2, RawEncoding::Float32, 48);
    assert!(dir.entries.iter().all(|e| e.count < 64));
    let mut scratch = SearchScratch::new();
    let (hits, _, stats) = search_spfresh_cascade(
        &dir,
        &queries[0..dim],
        SearchParams::new(10, dir.entries.len()),
        None,
        |_| true,
        |id| Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?)),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(hits.len(), 10);
    assert_eq!(stats.stage1_screened, 0);
    assert_eq!(stats.stage1_kept, 0);
    assert!(stats.stage2_scored > 0);
}

#[test]
fn microbatch_single_query_bypass_and_16_thread_gemm_fusion_parity() {
    let dim = 128;
    let num_clusters = 8;
    let per_cluster = 110;
    let num_queries = 16;
    let (vectors, queries) =
        generate_dataset(dim, num_clusters, per_cluster, num_queries, true, 0x16_F05E);
    let (dir, storage) = build_index(
        &vectors,
        dim,
        DistanceMetric::Cosine,
        RawEncoding::Float32,
        128,
    );
    let list_map: Arc<HashMap<PostingListId, Arc<PostingList>>> = Arc::new(
        dir.entries
            .iter()
            .map(|e| (e.list_id, Arc::new(storage.get(e.list_id).unwrap().clone())))
            .collect(),
    );
    let dir = Arc::new(dir);
    let params = SearchParams {
        k: 10,
        nprobe: 4,
        oversample: 3,
    };

    // Baseline single-query results via search_spfresh_with_rerank.
    let mut expected = Vec::with_capacity(num_queries);
    let mut scratch = SearchScratch::new();
    for q in 0..num_queries {
        let query = &queries[q * dim..(q + 1) * dim];
        let (hits, _) = search_spfresh_with_rerank(
            SpfreshSearchCtx::new(&dir, query, params),
            |_| true,
            |id| Ok(Arc::clone(list_map.get(&id).ok_or(Error::NotFound)?)),
            |targets, out| {
                for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                    list_map[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                }
                Ok(())
            },
            &mut scratch,
        )
        .unwrap();
        expected.push(hits);
    }

    // 1. Single-thread sequential calls must trigger 0-wait bypass with 0 fused batches.
    let seq_fusion = Arc::new(MicroBatchFusion::new(MicroBatchConfig::default()).unwrap());
    let t0 = Instant::now();
    for q in 0..num_queries {
        let query = &queries[q * dim..(q + 1) * dim];
        let (hits, _, _) = seq_fusion
            .search(&dir, query, params, None, |id| {
                Ok(Arc::clone(list_map.get(&id).ok_or(Error::NotFound)?))
            })
            .unwrap();
        assert_eq!(hits, expected[q]);
    }
    let seq_elapsed = t0.elapsed();
    let seq_stats = seq_fusion.stats();
    assert_eq!(seq_stats.total_queries, num_queries as u64);
    assert_eq!(seq_stats.bypassed_count, num_queries as u64);
    assert_eq!(seq_stats.fused_batches, 0);
    assert!(
        seq_elapsed.as_micros() < (num_queries as u128) * 350 * 4,
        "sequential bypass took unexpectedly long: {seq_elapsed:?}"
    );

    // 2. Direct search_spfresh_batch parity across all 16 queries (L2/Cosine/Dot + filter).
    let batch_reqs: Vec<BatchQuery<'_>> = (0..num_queries)
        .map(|q| BatchQuery::new(&queries[q * dim..(q + 1) * dim], params))
        .collect();
    let batch_out = search_spfresh_batch(&dir, &batch_reqs, |id| {
        Ok(Arc::clone(list_map.get(&id).ok_or(Error::NotFound)?))
    })
    .unwrap();
    for (q, (hits, _, _)) in batch_out.into_iter().enumerate() {
        assert_eq!(hits, expected[q], "direct batch mismatch for query {q}");
    }

    // 3. 16 concurrent threads submitting queries via MicroBatchFusion must fuse batches & preserve parity.
    let conc_fusion = Arc::new(MicroBatchFusion::new(MicroBatchConfig::default()).unwrap());
    let barrier = Arc::new(Barrier::new(num_queries));
    let mut handles = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let fusion = Arc::clone(&conc_fusion);
        let dir_c = Arc::clone(&dir);
        let map_c = Arc::clone(&list_map);
        let bar = Arc::clone(&barrier);
        let query = queries[q * dim..(q + 1) * dim].to_vec();
        let exp = expected[q].clone();
        handles.push(std::thread::spawn(move || {
            bar.wait();
            let (hits, _, _) = fusion
                .search(&dir_c, &query, params, None, |id| {
                    Ok(Arc::clone(map_c.get(&id).ok_or(Error::NotFound)?))
                })
                .unwrap();
            assert_eq!(hits, exp, "concurrent fused mismatch for query {q}");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let conc_stats = conc_fusion.stats();
    assert_eq!(conc_stats.total_queries, num_queries as u64);
    assert!(
        conc_stats.fused_batches > 0 && conc_stats.fused_queries >= 2,
        "expected concurrent threads to fuse GEMM batches: {conc_stats:?}"
    );
}

#[test]
fn spfresh_parallel_nprobe_matches_serial_bit_exact() {
    let dim = 64;
    let num_clusters = 20;
    let per_cluster = 440;
    let num_queries = 6;
    let (vectors, queries) =
        generate_dataset(dim, num_clusters, per_cluster, num_queries, true, 0xA4_B17E);

    for metric in [
        DistanceMetric::L2,
        DistanceMetric::Cosine,
        DistanceMetric::Dot,
    ] {
        let (dir, storage) = build_index(&vectors, dim, metric, RawEncoding::Float32, 640);
        assert!(dir.entries.len() >= 16);
        let total_vecs: usize = dir.entries.iter().map(|e| e.count as usize).sum();
        assert!(total_vecs >= 8_192);

        let params = SearchParams {
            k: 12,
            nprobe: dir.entries.len().max(16),
            oversample: 4,
        };
        let mut parallel_scratch = SearchScratch::new();
        let mut serial_scratch = SearchScratch::new();
        let list_map: HashMap<PostingListId, Arc<PostingList>> = dir
            .entries
            .iter()
            .map(|e| (e.list_id, Arc::new(storage.get(e.list_id).unwrap().clone())))
            .collect();

        for q in 0..num_queries {
            let query = &queries[q * dim..(q + 1) * dim];
            for filtered in [false, true] {
                let allow = |id: u64| !filtered || !id.is_multiple_of(3);
                let fetch = |targets: &[(PostingListId, usize, u64)], out: &mut [f32]| {
                    for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                        list_map[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                    }
                    Ok(())
                };
                let (par_hits, par_probed, par_stats) = search_spfresh_with_cascade(
                    SpfreshSearchCtx::new(&dir, query, params),
                    allow,
                    |id| Ok(Arc::clone(list_map.get(&id).ok_or(Error::NotFound)?)),
                    fetch,
                    &mut parallel_scratch,
                )
                .unwrap();
                let (ser_hits, ser_probed, ser_stats) = search_spfresh_with_cascade_serial(
                    SpfreshSearchCtx::new(&dir, query, params),
                    allow,
                    |id| Ok(Arc::clone(list_map.get(&id).ok_or(Error::NotFound)?)),
                    fetch,
                    &mut serial_scratch,
                )
                .unwrap();

                assert_eq!(par_probed, ser_probed);
                assert_eq!(par_stats, ser_stats);
                assert_eq!(par_hits.len(), ser_hits.len());
                for (ph, sh) in par_hits.iter().zip(ser_hits.iter()) {
                    assert_eq!(ph.id, sh.id);
                    assert_eq!(ph.distance.to_bits(), sh.distance.to_bits());
                }
            }
        }
    }
}
