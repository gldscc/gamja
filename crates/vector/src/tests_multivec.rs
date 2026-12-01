#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::{
    DistanceMetric,
    multivec::{
        MultiVectorCompression, MultiVectorIndex, MultiVectorSearchScratch, max_sim_exact,
        max_sim_metric_exact,
    },
    tests::TestRng,
};

#[test]
fn max_sim_exact_and_multivector_index_accuracy_and_filtering() {
    let q: [&[f32]; 2] = [&[1.0, 0.0, 0.0, 0.0], &[0.0, 1.0, 0.0, 0.0]];
    let d: [&[f32]; 2] = [&[0.8, 0.1, 0.0, 0.0], &[0.2, 0.9, 0.0, 0.0]];
    assert!((max_sim_exact(&q, &d) - 1.7).abs() < 1e-6);
    assert_eq!((max_sim_exact(&[], &d), max_sim_exact(&q, &[])), (0.0, 0.0));
    assert!(max_sim_metric_exact(&q, &d, DistanceMetric::Cosine).unwrap() > 1.8);
    assert!(max_sim_metric_exact(&[&[1.0, 2.0]], &[&[1.0]], DistanceMetric::Dot).is_err());

    let dim = 64;
    let mut rng = TestRng::new(0xC01B_E471);
    let mut exact = MultiVectorIndex::new(dim, MultiVectorCompression::ExactF32).unwrap();
    let mut rq4 = MultiVectorIndex::new(dim, MultiVectorCompression::RaBitQ4).unwrap();
    let qvecs: Vec<Vec<f32>> = (0..4).map(|_| rng.next_unit_vec(dim)).collect();
    let qrefs: Vec<&[f32]> = qvecs.iter().map(Vec::as_slice).collect();

    let mut docs = Vec::new();
    for id in 0..30u64 {
        let mut toks: Vec<Vec<f32>> = (0..40).map(|_| rng.next_unit_vec(dim)).collect();
        if id == 7 {
            for (i, qv) in qvecs.iter().enumerate() {
                toks[i * 10] = qv.clone();
            }
        } else if id == 19 {
            toks[3] = qvecs[0].clone();
            toks[35] = qvecs[2].clone();
        }
        exact.upsert_doc_vecs(id, &toks).unwrap();
        rq4.upsert_doc_vecs(id, &toks).unwrap();
        docs.push((id, toks));
    }

    let eh = exact.search(&qrefs, 5, None).unwrap();
    let rh = rq4.search(&qrefs, 5, None).unwrap();
    assert_eq!((eh[0].0, eh[1].0, rh[0].0, rh[1].0), (7, 19, 7, 19));

    for (id, toks) in &docs {
        let drefs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
        let ref_s = max_sim_exact(&qrefs, &drefs);
        assert!(
            (exact
                .get(*id)
                .unwrap()
                .score_exact(&qrefs, DistanceMetric::Dot)
                .unwrap()
                - ref_s)
                .abs()
                < 1e-5
        );
        let one: HashSet<u64> = [*id].into_iter().collect();
        assert!((rq4.search(&qrefs, 1, Some(&one)).unwrap()[0].1 - ref_s).abs() < 0.25);
    }

    let mut allowed: HashSet<u64> = (0..30).collect();
    allowed.remove(&7);
    assert_eq!(exact.search(&qrefs, 3, Some(&allowed)).unwrap()[0].0, 19);
    assert_eq!(rq4.search(&qrefs, 3, Some(&allowed)).unwrap()[0].0, 19);
    assert!(rq4.remove_doc(19) && !rq4.remove_doc(19) && rq4.len() == 29);

    let mut sc = MultiVectorSearchScratch::new();
    assert_eq!(sc.reserved_bytes(), 0);
    assert_eq!(
        exact.search_with_scratch(&qrefs, 5, None, &mut sc).unwrap(),
        eh
    );
    assert_eq!(
        rq4.search_with_scratch(&qrefs, 3, Some(&allowed), &mut sc)
            .unwrap(),
        rq4.search(&qrefs, 3, Some(&allowed)).unwrap()
    );
    assert!(sc.reserved_bytes() > 0);
}
