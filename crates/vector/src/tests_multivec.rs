#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::{
    DistanceMetric,
    multivec::{
        MultiVectorCompression, MultiVectorIndex, MultiVectorSearchScratch, max_sim_exact,
        max_sim_metric_exact,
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

    fn next_unit_vec(&mut self, dim: usize) -> Vec<f32> {
        let mut v = Vec::with_capacity(dim);
        let mut norm_sq = 0.0f32;
        for _ in 0..dim {
            let u = ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
            let x = u * 2.0 - 1.0;
            norm_sq += x * x;
            v.push(x);
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for x in &mut v {
            *x *= inv;
        }
        v
    }
}

#[test]
fn max_sim_exact_computes_colbert_late_interaction() {
    let q1 = [1.0f32, 0.0, 0.0, 0.0];
    let q2 = [0.0f32, 1.0, 0.0, 0.0];
    let d1 = [0.8f32, 0.1, 0.0, 0.0];
    let d2 = [0.2f32, 0.9, 0.0, 0.0];
    let query: [&[f32]; 2] = [&q1, &q2];
    let doc: [&[f32]; 2] = [&d1, &d2];

    let score = max_sim_exact(&query, &doc);
    assert!((score - 1.7).abs() < 1e-6);
    assert_eq!(max_sim_exact(&[], &doc), 0.0);
    assert_eq!(max_sim_exact(&query, &[]), 0.0);

    let cos = max_sim_metric_exact(&query, &doc, DistanceMetric::Cosine).unwrap();
    assert!(cos > 1.8);
    assert!(max_sim_metric_exact(&[&[1.0, 2.0]], &[&[1.0]], DistanceMetric::Dot).is_err());
}

#[test]
fn multivector_index_exact_and_rabitq4_accuracy_and_filtering() {
    let dim = 64;
    let mut rng = Rng::new(0xC01B_E471);

    let mut exact_idx = MultiVectorIndex::new(dim, MultiVectorCompression::ExactF32).unwrap();
    let mut rq4_idx = MultiVectorIndex::new(dim, MultiVectorCompression::RaBitQ4).unwrap();

    // Plant query tokens and 30 multi-token documents (40 tokens each -> spans 2 FastScan32 blocks).
    let query_vecs: Vec<Vec<f32>> = (0..4).map(|_| rng.next_unit_vec(dim)).collect();
    let query_refs: Vec<&[f32]> = query_vecs.iter().map(Vec::as_slice).collect();

    let mut raw_docs: Vec<(u64, Vec<Vec<f32>>)> = Vec::new();
    for doc_id in 0..30u64 {
        let mut toks: Vec<Vec<f32>> = (0..40).map(|_| rng.next_unit_vec(dim)).collect();
        if doc_id == 7 {
            // Strong match across all 4 query tokens
            for (i, q) in query_vecs.iter().enumerate() {
                toks[i * 10] = q.clone();
            }
        } else if doc_id == 19 {
            // Partial match on 2 query tokens
            toks[3] = query_vecs[0].clone();
            toks[35] = query_vecs[2].clone();
        }
        exact_idx.upsert_doc_vecs(doc_id, &toks).unwrap();
        rq4_idx.upsert_doc_vecs(doc_id, &toks).unwrap();
        raw_docs.push((doc_id, toks));
    }

    let exact_hits = exact_idx.search(&query_refs, 5, None).unwrap();
    let rq4_hits = rq4_idx.search(&query_refs, 5, None).unwrap();

    assert_eq!(exact_hits[0].0, 7);
    assert_eq!(exact_hits[1].0, 19);
    assert_eq!(rq4_hits[0].0, 7);
    assert_eq!(rq4_hits[1].0, 19);

    // Check RaBitQ4 MaxSim approximation accuracy against max_sim_exact across all docs.
    for (doc_id, toks) in &raw_docs {
        let doc_refs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
        let ref_score = max_sim_exact(&query_refs, &doc_refs);
        let rq_doc = rq4_idx.get(*doc_id).unwrap();
        let exact_from_idx = exact_idx
            .get(*doc_id)
            .unwrap()
            .score_exact(&query_refs, DistanceMetric::Dot)
            .unwrap();
        assert!((exact_from_idx - ref_score).abs() < 1e-5);

        let single_allow: HashSet<u64> = [*doc_id].into_iter().collect();
        let rq_res = rq4_idx.search(&query_refs, 1, Some(&single_allow)).unwrap();
        let err = (rq_res[0].1 - ref_score).abs();
        assert!(
            err < 0.25,
            "RaBitQ4 MaxSim error too high for doc {doc_id} (tokens={}): approx={} exact={}",
            rq_doc.num_tokens(),
            rq_res[0].1,
            ref_score
        );
    }

    // Filtered search excluding doc 7 promotes doc 19 to top-1.
    let mut allowed: HashSet<u64> = (0..30).collect();
    allowed.remove(&7);
    assert_eq!(
        exact_idx.search(&query_refs, 3, Some(&allowed)).unwrap()[0].0,
        19
    );
    assert_eq!(
        rq4_idx.search(&query_refs, 3, Some(&allowed)).unwrap()[0].0,
        19
    );

    assert!(rq4_idx.remove_doc(19));
    assert!(!rq4_idx.remove_doc(19));
    assert_eq!(rq4_idx.len(), 29);

    // Scratch-reusing searches produce identical results for both ExactF32 and RaBitQ4.
    let mut mv_scratch = MultiVectorSearchScratch::new();
    assert_eq!(mv_scratch.reserved_bytes(), 0);
    let exact_scratch_hits = exact_idx
        .search_with_scratch(&query_refs, 5, None, &mut mv_scratch)
        .unwrap();
    assert_eq!(exact_scratch_hits, exact_hits);
    let rq4_expected = rq4_idx.search(&query_refs, 3, Some(&allowed)).unwrap();
    let rq4_scratch_hits = rq4_idx
        .search_with_scratch(&query_refs, 3, Some(&allowed), &mut mv_scratch)
        .unwrap();
    assert_eq!(rq4_scratch_hits, rq4_expected);
    assert!(mv_scratch.reserved_bytes() > 0);
}
