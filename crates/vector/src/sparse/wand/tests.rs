#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use super::{
    BlockMaxWandIndex, DEFAULT_MAX_DENSE_DOCS, DocLenTable, SparseScoreMode, WandSearchScratch,
    wand_search_lists_with_scratch,
};

#[test]
fn doc_len_table_boundaries_mutations_and_promotion() {
    let mut t = DocLenTable::with_dense_limit(8);
    assert!(t.is_empty() && t.get(0).is_none() && t.get_or_one(0) == 1);
    for (k, v) in [(0, 12), (7, 34), (8, 56), (u64::MAX, 78)] {
        assert_eq!(t.insert(k, v), None);
    }
    assert_eq!((t.len(), t.dense_slice().len(), t.sparse_len()), (4, 8, 2));
    assert_eq!(
        (t.get(0), t.get(3), t.get_or_one(3), t.get(u64::MAX)),
        (Some(12), None, 1, Some(78))
    );
    assert_eq!((t.insert(0, 15), t.insert(8, 60)), (Some(12), Some(56)));
    assert_eq!(t.insert(7, 0), Some(34));
    assert_eq!(
        (
            t.dense_slice()[7],
            t.sparse_len(),
            t.get(7),
            t.get_or_one(7)
        ),
        (0, 3, Some(0), 0)
    );
    assert_eq!(t.insert(7, 42), Some(0));
    assert_eq!((t.dense_slice()[7], t.sparse_len()), (42, 2));
    assert_eq!(
        (t.remove(7), t.remove(7), t.remove(u64::MAX), t.remove(999)),
        (Some(42), None, Some(78), None)
    );
    assert_eq!(
        t.iter().collect::<BTreeMap<_, _>>(),
        BTreeMap::from([(0, 15), (8, 60)])
    );

    let mut map: HashMap<u64, u32> = (0..32u64).map(|i| (i, (i as u32 % 10) + 1)).collect();
    map.extend([(50, 0), (5_000_000, 99)]);
    let (d_def, d_cap, d_sp) = (
        DocLenTable::from_map(&map),
        DocLenTable::from_map_with_dense_limit(&map, 16),
        DocLenTable::from_map_with_dense_limit(&map, 0),
    );
    assert!(
        d_def == d_cap
            && d_def == d_sp
            && d_sp.dense_slice().is_empty()
            && d_cap.dense_slice().len() == 16
    );

    let mut grow = DocLenTable::new();
    assert_eq!(grow.insert(1_100, 25), None);
    for id in 0..300u64 {
        grow.insert(id, 10);
    }
    assert_eq!(
        (grow.insert(1_100, 30), grow.sparse_len(), grow.get(1_100)),
        (Some(25), 0, Some(30))
    );
    assert!(grow.dense_slice().len() <= DEFAULT_MAX_DENSE_DOCS);
}

#[test]
fn wand_bm25_table_matches_hashmap_and_brute_force() {
    let mut idx = BlockMaxWandIndex::with_default_bm25();
    for id in 0..600u64 {
        let mut terms = vec![(1u32, 1u32)];
        if id % 4 == 0 {
            terms.push((2, ((id % 3) + 1) as u32));
        }
        if id % 37 == 3 {
            terms.push((3, 5));
        }
        idx.upsert_bm25_doc(id, &terms, ((id % 30) + 5) as u32)
            .unwrap();
    }
    idx.upsert_bm25_doc(2_000_000_000, &[(1, 2), (2, 4), (3, 7)], 12)
        .unwrap();
    idx.upsert_bm25_doc(u64::MAX - 1, &[(2, 3), (3, 9)], 9)
        .unwrap();
    assert!(idx.remove_doc(111));

    let full = idx.doc_len_table();
    let mixed = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 256);
    let sparse = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 0);
    assert!(
        full.sparse_len() >= 2
            && mixed.dense_slice().len() == 256
            && sparse.dense_slice().is_empty()
    );

    let mut sc = WandSearchScratch::new();
    for q in [
        vec![(1u32, 1u32), (2, 2), (3, 3)],
        vec![(1, 1), (3, 1)],
        vec![(2, 4)],
    ] {
        let exact = idx.brute_force_bm25(&q, 10, |_| true).unwrap();
        let hash = idx.search_bm25(&q, 10, |_| true).unwrap();
        assert_eq!(
            idx.search_bm25_with_table(&q, &full, 10, |_| true).unwrap(),
            hash
        );
        assert_eq!(
            idx.search_bm25_with_table_and_scratch(&q, &mixed, 10, |_| true, &mut sc)
                .unwrap(),
            hash
        );
        assert_eq!(
            idx.search_bm25_with_table_and_scratch(&q, &sparse, 10, |_| true, &mut sc)
                .unwrap(),
            hash
        );
        assert_eq!(hash.len(), exact.len());
        for (a, b) in hash.iter().zip(&exact) {
            assert!(a.0 == b.0 && (a.1 - b.1).abs() < 1e-5);
        }
        let refs: Vec<_> = q
            .iter()
            .filter_map(|&(tid, qtf)| idx.lists.get(&tid).map(|l| (qtf as f32, l)))
            .collect();
        let (avg_dl, params, num_docs) = (idx.avg_doc_len(), idx.params(), idx.num_docs() as u64);
        let filtered_mixed = wand_search_lists_with_scratch(
            &refs,
            SparseScoreMode::Bm25Table {
                doc_lens: &mixed,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut sc,
        );
        let filtered_sparse = wand_search_lists_with_scratch(
            &refs,
            SparseScoreMode::Bm25Table {
                doc_lens: &sparse,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut sc,
        );
        assert_eq!(filtered_mixed, filtered_sparse);
        let filtered_exact = idx.brute_force_bm25(&q, 10, |id| id % 2 == 0).unwrap();
        assert_eq!(filtered_mixed.len(), filtered_exact.len());
        for (a, b) in filtered_mixed.iter().zip(&filtered_exact) {
            assert!(a.0 == b.0 && (a.1 - b.1).abs() < 1e-5);
        }
    }
}
