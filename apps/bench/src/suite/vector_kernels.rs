//! `crates/vector` 1536-dim SIMD, RaBitQ4, FastScan32, and SPFresh Top-10 benchmarks.

use super::{BenchMetric, summarize_metric};
use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{Rng, nanos},
};
use std::{hint::black_box, sync::Arc, time::Instant};
use vector::{
    DistanceMetric, FastScanBlock32, FwhtRotator, PreparedQuery, Quantizer, QuantizerKind,
    QueryLut4, RaBitQ4Quantizer, RawEncoding, SearchParams, SearchScratch, simd,
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, SpfreshConfig, VectorUpsert, apply_mutations,
        search_spfresh,
    },
};

const DIM: usize = 1536;
const KERNEL_BATCH: usize = 64;
const NUM_PAIRS: usize = 64;
const SPFRESH_DOCS: usize = 1024;
const SPFRESH_CLUSTERS: usize = 16;

fn bench_kernel<F>(
    name: &'static str,
    samples: usize,
    bytes_per_op: Option<u64>,
    mut op: F,
) -> BenchMetric
where
    F: FnMut(usize),
{
    for i in 0..16 {
        op(i);
    }
    let mut series = Series::new(samples);
    let wall = Instant::now();
    for s in 0..samples {
        let t0 = Instant::now();
        for b in 0..KERNEL_BATCH {
            op(s * KERNEL_BATCH + b);
        }
        series.push(nanos(t0), 0, true);
    }
    summarize_metric(
        "vector",
        name,
        series,
        nanos(wall),
        KERNEL_BATCH as u64,
        bytes_per_op,
    )
}

pub(super) fn run(args: &Args) -> Result<Vec<BenchMetric>> {
    let mut rng = Rng::new(args.settings.seed ^ 0x5645_4331_3533_3600);
    let samples = args.settings.iterations.clamp(64, 1024);

    let vecs_a: Vec<Vec<f32>> = (0..NUM_PAIRS).map(|_| rng.next_unit_vec(DIM)).collect();
    let vecs_b: Vec<Vec<f32>> = (0..NUM_PAIRS).map(|_| rng.next_unit_vec(DIM)).collect();
    let i8_a: Vec<Vec<i8>> = (0..NUM_PAIRS)
        .map(|_| (0..DIM).map(|_| rng.next_u64() as i8).collect())
        .collect();
    let i8_b: Vec<Vec<i8>> = (0..NUM_PAIRS)
        .map(|_| (0..DIM).map(|_| rng.next_u64() as i8).collect())
        .collect();
    let bin_len = DIM / 8;
    let bin_a: Vec<Vec<u8>> = (0..NUM_PAIRS)
        .map(|_| (0..bin_len).map(|_| rng.next_u64() as u8).collect())
        .collect();
    let bin_b: Vec<Vec<u8>> = (0..NUM_PAIRS)
        .map(|_| (0..bin_len).map(|_| rng.next_u64() as u8).collect())
        .collect();

    let f32_pair_bytes = Some((DIM * 2 * size_of::<f32>()) as u64);
    let mut out = Vec::with_capacity(8);

    out.push(bench_kernel(
        "dot_f32_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::dot_f32(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "l2_squared_f32_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::l2_squared_f32(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "cosine_distance_f32_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::cosine_distance_f32(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "dot_f32_scalar_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::dot_f32_scalar(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "l2_squared_f32_scalar_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::l2_squared_f32_scalar(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "cosine_distance_f32_scalar_1536d",
        samples,
        f32_pair_bytes,
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::cosine_distance_f32_scalar(
                black_box(&vecs_a[idx]),
                black_box(&vecs_b[idx]),
            ));
        },
    ));

    out.push(bench_kernel(
        "dot_i8_1536d",
        samples,
        Some((DIM * 2) as u64),
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::dot_i8(black_box(&i8_a[idx]), black_box(&i8_b[idx])));
        },
    ));

    out.push(bench_kernel(
        "hamming_binary_1536b",
        samples,
        Some((bin_len * 2) as u64),
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(simd::hamming_binary(
                black_box(&bin_a[idx]),
                black_box(&bin_b[idx]),
            ));
        },
    ));

    // RaBitQ4 estimate_dot_prepared via Quantizer::score_prepared (1536-dim -> padded 2048)
    let rq4 = RaBitQ4Quantizer::new(DIM);
    let mut prepared = PreparedQuery::default();
    rq4.prepare_query_into(&vecs_a[0], &mut prepared)?;
    let mut codes = Vec::with_capacity(NUM_PAIRS);
    let mut metas = Vec::with_capacity(NUM_PAIRS);
    for v in &vecs_b {
        let mut code = vec![0u8; rq4.code_bytes()];
        let mut meta = vec![0u8; rq4.meta_bytes()];
        rq4.encode(v, &mut code, &mut meta)?;
        codes.push(code);
        metas.push(meta);
    }
    let mut scratch_f32 = Vec::new();
    out.push(bench_kernel(
        "rabitq4_estimate_dot_1536d",
        samples,
        Some((rq4.code_bytes() + rq4.meta_bytes()) as u64),
        |i| {
            let idx = i % NUM_PAIRS;
            black_box(rq4.score_prepared(
                black_box(&prepared),
                DistanceMetric::Dot,
                black_box(&codes[idx]),
                black_box(&metas[idx]),
                &mut scratch_f32,
            ));
        },
    ));

    // FastScan32 LUT accumulate on 1536-dim (padded 2048 -> 1024 pairs)
    let pdim = rq4.padded_dim();
    let mut block32 = FastScanBlock32::new(pdim)?;
    for lane in 0..32 {
        block32.pack_vector(lane, &codes[lane % NUM_PAIRS])?;
    }
    let rotator = FwhtRotator::new(DIM, FwhtRotator::default_seed());
    let mut rotated_q = vec![0.0f32; pdim];
    rotator.rotate_into(&vecs_a[0], &mut rotated_q)?;
    let qlut = QueryLut4::from_rotated_query(&rotated_q)?;
    let mut out_u32 = [0u32; 32];
    out.push(bench_kernel(
        "fastscan32_lut_1536d_x32",
        samples,
        Some((block32.as_blocks().len() * 32) as u64),
        |_| {
            simd::fastscan32_lut_blocks(
                black_box(block32.as_blocks()),
                black_box(qlut.luts()),
                black_box(&mut out_u32),
            );
        },
    ));

    // SPFresh Top-10 search on 1536-dim corpus (1024 docs, 16 centroids, RaBitQ4)
    out.push(bench_spfresh_1536d(args, &mut rng)?);
    Ok(out)
}

fn bench_spfresh_1536d(args: &Args, rng: &mut Rng) -> Result<BenchMetric> {
    let mut centers = Vec::with_capacity(SPFRESH_CLUSTERS);
    for _ in 0..SPFRESH_CLUSTERS {
        centers.push(rng.next_unit_vec(DIM));
    }
    let mut docs = Vec::with_capacity(SPFRESH_DOCS * DIM);
    for i in 0..SPFRESH_DOCS {
        let c = &centers[i % SPFRESH_CLUSTERS];
        for &val in c {
            docs.push(val + rng.next_normal() * 0.04);
        }
    }
    let mut cfg = SpfreshConfig::new(DIM, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.raw_encoding = RawEncoding::Float32;
    let dir = CentroidDirectory::new(cfg)?;
    let mut storage = InMemoryPostingStorage::new();
    let upserts: Vec<VectorUpsert<'_>> = (0..SPFRESH_DOCS)
        .map(|i| VectorUpsert {
            id: i as u64,
            version: 1,
            pk_hash: (i % 8) as u64,
            old_list_id: None,
            vector: &docs[i * DIM..(i + 1) * DIM],
        })
        .collect();
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[])?;
    storage.apply(&outcome);
    let dir = outcome.directory;

    let n_queries = args.settings.iterations.clamp(24, 200);
    let queries: Vec<Vec<f32>> = (0..n_queries)
        .map(|q| {
            let c = &centers[q % SPFRESH_CLUSTERS];
            c.iter().map(|&v| v + rng.next_normal() * 0.04).collect()
        })
        .collect();
    let params = SearchParams {
        k: 10,
        nprobe: 8,
        oversample: 4,
    };
    let mut scratch = SearchScratch::new();
    let _ = search_spfresh(
        &dir,
        &queries[0],
        params,
        None,
        |_| true,
        |lid| {
            storage
                .get(lid)
                .cloned()
                .map(Arc::new)
                .ok_or(vector::Error::NotFound)
        },
        &mut scratch,
    )?;

    let mut series = Series::new(n_queries);
    let wall = Instant::now();
    for q in &queries {
        let t0 = Instant::now();
        let res = search_spfresh(
            &dir,
            q,
            params,
            None,
            |_| true,
            |lid| {
                storage
                    .get(lid)
                    .cloned()
                    .map(Arc::new)
                    .ok_or(vector::Error::NotFound)
            },
            &mut scratch,
        );
        let dt = nanos(t0);
        match res {
            Ok((hits, _)) => {
                black_box(hits.len());
                series.push(dt, 0, true);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    Ok(summarize_metric(
        "vector",
        "spfresh_top10_1536d_1k",
        series,
        nanos(wall),
        1,
        None,
    ))
}
