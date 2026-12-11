//! Heap-allocation and byte-parity regressions for `Int8ScalarQuantizer`.
//!
//! Uses a dedicated thread-local counting `#[global_allocator]` so that
//! `Int8ScalarQuantizer::encode` (and reused `prepare_query_into`) is proven to
//! perform zero heap allocations across normal, constant, and varied-dimension
//! vectors while producing byte-for-byte identical codes, metadata, decodes,
//! and scores.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};
use vector::{DistanceMetric, Error, Int8ScalarQuantizer, PreparedQuery, Quantizer};

struct CountingAlloc;

thread_local! {
    static ACTIVE_COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

fn record_alloc() {
    let _ = ACTIVE_COUNT.try_with(|cell| {
        if let Some(count) = cell.get() {
            cell.set(Some(count.saturating_add(1)));
        }
    });
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All allocations are forwarded to System with the same layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forward System allocation and caller layouts unchanged.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn count_thread_allocations<T>(run: impl FnOnce() -> T) -> (T, usize) {
    assert!(ACTIVE_COUNT.get().is_none());
    ACTIVE_COUNT.set(Some(0));
    let out = run();
    let count = ACTIVE_COUNT
        .take()
        .expect("allocation counter active until call returns");
    (out, count)
}

/// Independent reference implementation of the canonical Int8 affine encoding
/// specification to verify byte-for-byte parity for code, metadata, and decode.
fn reference_int8_encode(vec: &[f32]) -> (Vec<u8>, [u8; 16], Vec<f32>) {
    if vec.is_empty() {
        return (Vec::new(), [0u8; 16], Vec::new());
    }
    let mut min = f32::INFINITY;
    let mut max = f32::NEG_INFINITY;
    let mut norm_sq = 0.0f32;
    for &v in vec {
        min = min.min(v);
        max = max.max(v);
        norm_sq += v * v;
    }
    let span = max - min;
    let scale = if span > 0.0 && span.is_finite() {
        span / 254.0
    } else {
        0.0
    };
    let offset = min + 127.0 * scale;
    let mut sum_q = 0i32;
    let mut code = Vec::with_capacity(vec.len());
    if scale == 0.0 {
        code.resize(vec.len(), 0);
    } else {
        let inv_scale = 1.0 / scale;
        for &v in vec {
            let q = ((v - offset) * inv_scale).round().clamp(-127.0, 127.0) as i8;
            sum_q += q as i32;
            code.push(q as u8);
        }
    }
    let mut meta = [0u8; 16];
    meta[0..4].copy_from_slice(&min.to_le_bytes());
    meta[4..8].copy_from_slice(&scale.to_le_bytes());
    meta[8..12].copy_from_slice(&(sum_q as f32).to_le_bytes());
    meta[12..16].copy_from_slice(&norm_sq.to_le_bytes());

    let decoded = code
        .iter()
        .map(|&b| offset + (b as i8 as f32) * scale)
        .collect();
    (code, meta, decoded)
}

fn deterministic_vec(dim: usize, seed: u64) -> Vec<f32> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    (0..dim)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let unit = ((state >> 40) as f32) / ((1u32 << 24) as f32);
            (unit - 0.5) * 20.0
        })
        .collect()
}

#[test]
fn int8_encode_performs_zero_heap_allocations_and_matches_reference_parity() {
    let dims = [0usize, 1, 3, 7, 16, 31, 64, 128, 256, 384];
    let mut scratch = Vec::new();

    for &dim in &dims {
        let q = Int8ScalarQuantizer::new(dim);
        let normal = deterministic_vec(dim, 0x1417_0001 ^ (dim as u64));
        let query = deterministic_vec(dim, 0x1417_9999 ^ (dim as u64));
        let constant = vec![3.25f32; dim];
        let all_zero = vec![0.0f32; dim];
        let mut overflow_span = vec![0.0f32; dim];
        if dim >= 2 {
            overflow_span[0] = -f32::MAX;
            overflow_span[dim - 1] = f32::MAX;
        }

        let cases = [
            ("normal", &normal),
            ("constant", &constant),
            ("all_zero", &all_zero),
            ("overflow_span", &overflow_span),
        ];

        let mut code_out = vec![0xA5u8; q.code_bytes()];
        let mut meta_out = vec![0x5Au8; q.meta_bytes()];
        let mut decoded = vec![f32::NAN; dim];
        let prepared = q.prepare_query(&query).unwrap();

        for (label, vec) in cases {
            // Pre-fill buffers with non-zero sentinels to confirm full in-place overwrite.
            code_out.fill(0xA5);
            meta_out.fill(0x5A);

            let (res, allocs) =
                count_thread_allocations(|| q.encode(vec, &mut code_out, &mut meta_out));
            res.unwrap();
            assert_eq!(
                allocs, 0,
                "dim={dim} case={label}: Int8ScalarQuantizer::encode must perform 0 heap allocations"
            );

            let (ref_code, ref_meta, ref_decoded) = reference_int8_encode(vec);
            assert_eq!(
                code_out, ref_code,
                "dim={dim} case={label}: encoded bytes diverged from reference"
            );
            assert_eq!(
                meta_out.as_slice(),
                &ref_meta,
                "dim={dim} case={label}: metadata bytes diverged from reference"
            );

            let (dec_res, dec_allocs) =
                count_thread_allocations(|| q.decode(&code_out, &meta_out, &mut decoded));
            dec_res.unwrap();
            assert_eq!(dec_allocs, 0);
            for (got, want) in decoded.iter().zip(ref_decoded.iter()) {
                assert_eq!(
                    got.to_bits(),
                    want.to_bits(),
                    "dim={dim} case={label}: decode bits diverged"
                );
            }

            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let s1 = q.score_prepared(&prepared, metric, &code_out, &meta_out, &mut scratch);
                let s2 = q.score_prepared(&prepared, metric, &ref_code, &ref_meta, &mut scratch);
                assert_eq!(
                    s1.to_bits(),
                    s2.to_bits(),
                    "dim={dim} case={label} metric={metric:?}: score bits diverged"
                );
            }
        }
    }
}

#[test]
fn int8_prepare_query_into_reuses_buffer_with_zero_allocations() {
    let mut prepared = PreparedQuery::default();

    // Warm up at largest dimension so subsequent calls reuse capacity.
    let q_large = Int8ScalarQuantizer::new(256);
    let warm_vec = deterministic_vec(256, 1);
    q_large
        .prepare_query_into(&warm_vec, &mut prepared)
        .unwrap();

    for &(dim, seed) in &[(256usize, 2u64), (256, 3), (64, 4), (1, 5), (0, 6)] {
        let q = Int8ScalarQuantizer::new(dim);
        let normal = deterministic_vec(dim, seed);
        let constant = vec![-2.5f32; dim];

        for query in [&normal, &constant] {
            let (res, allocs) =
                count_thread_allocations(|| q.prepare_query_into(query, &mut prepared));
            res.unwrap();
            assert_eq!(
                allocs, 0,
                "dim={dim}: reused prepare_query_into must perform 0 heap allocations"
            );

            // Verify prepared query scores identically to a freshly allocated one.
            let fresh = q.prepare_query(query).unwrap();
            let target = deterministic_vec(dim, seed ^ 0x5555);
            let mut code = vec![0u8; q.code_bytes()];
            let mut meta = vec![0u8; q.meta_bytes()];
            q.encode(&target, &mut code, &mut meta).unwrap();
            let mut scratch = Vec::new();
            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let reused_score = q.score_prepared(&prepared, metric, &code, &meta, &mut scratch);
                let fresh_score = q.score_prepared(&fresh, metric, &code, &meta, &mut scratch);
                assert_eq!(
                    reused_score.to_bits(),
                    fresh_score.to_bits(),
                    "dim={dim} metric={metric:?}: reused PreparedQuery diverged from fresh"
                );
            }
        }
    }
}

#[test]
fn int8_encode_and_prepare_reject_mismatched_dimensions_without_mutating_outputs() {
    let q = Int8ScalarQuantizer::new(8);
    let vec_ok = deterministic_vec(8, 42);
    let vec_short = deterministic_vec(7, 42);

    let mut code = vec![0xCCu8; 8];
    let mut meta = vec![0xDDu8; 16];

    assert!(matches!(
        q.encode(&vec_short, &mut code, &mut meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(code.iter().all(|&b| b == 0xCC));
    assert!(meta.iter().all(|&b| b == 0xDD));

    let mut short_code = vec![0xCCu8; 7];
    assert!(matches!(
        q.encode(&vec_ok, &mut short_code, &mut meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(short_code.iter().all(|&b| b == 0xCC));
    assert!(meta.iter().all(|&b| b == 0xDD));

    let mut short_meta = vec![0xDDu8; 12];
    assert!(matches!(
        q.encode(&vec_ok, &mut code, &mut short_meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(code.iter().all(|&b| b == 0xCC));
    assert!(short_meta.iter().all(|&b| b == 0xDD));

    let mut prepared = PreparedQuery::default();
    assert!(matches!(
        q.prepare_query_into(&vec_short, &mut prepared),
        Err(Error::InvalidArgument(_))
    ));
}
