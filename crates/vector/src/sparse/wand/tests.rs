//! Unit and parity tests for [`DocLenTable`] and Block-Max WAND BM25 table lookup.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use super::{
    BlockMaxWandIndex, DEFAULT_MAX_DENSE_DOCS, DocLenTable, SparseScoreMode, WandSearchScratch,
    wand_search_lists_with_scratch,
};

#[test]
fn doc_len_table_dense_sparse_boundaries_and_mutations() {
    let mut table = DocLenTable::with_dense_limit(8);
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);
    assert_eq!(table.get(0), None);
    assert_eq!(table.get_or_one(0), 1);

    // Dense boundary: doc_id 0 and 7 fit in dense, 8 and u64::MAX fall back to sparse.
    assert_eq!(table.insert(0, 12), None);
    assert_eq!(table.insert(7, 34), None);
    assert_eq!(table.insert(8, 56), None);
    assert_eq!(table.insert(u64::MAX, 78), None);

    assert_eq!(table.len(), 4);
    assert_eq!(table.dense_slice().len(), 8);
    assert_eq!(table.sparse_len(), 2);
    assert_eq!(table.get(0), Some(12));
    assert_eq!(table.get(3), None);
    assert_eq!(table.get_or_one(3), 1);
    assert_eq!(table.get(7), Some(34));
    assert_eq!(table.get(8), Some(56));
    assert_eq!(table.get(u64::MAX), Some(78));

    // Overwrite dense and sparse entries without changing len().
    assert_eq!(table.insert(0, 15), Some(12));
    assert_eq!(table.insert(8, 60), Some(56));
    assert_eq!(table.len(), 4);
    assert_eq!(table.get(0), Some(15));
    assert_eq!(table.get(8), Some(60));

    // Zero length moves a dense entry to sparse fallback losslessly.
    assert_eq!(table.insert(7, 0), Some(34));
    assert_eq!(table.len(), 4);
    assert_eq!(table.dense_slice()[7], 0);
    assert_eq!(table.sparse_len(), 3);
    assert_eq!(table.get(7), Some(0));
    assert_eq!(table.get_or_one(7), 0);

    // Restoring a positive length returns it to the dense fast-path.
    assert_eq!(table.insert(7, 42), Some(0));
    assert_eq!(table.dense_slice()[7], 42);
    assert_eq!(table.sparse_len(), 2);
    assert_eq!(table.get(7), Some(42));

    // Removal across dense, sparse, and absent IDs.
    assert_eq!(table.remove(7), Some(42));
    assert_eq!(table.remove(7), None);
    assert_eq!(table.remove(u64::MAX), Some(78));
    assert_eq!(table.remove(999), None);
    assert_eq!(table.len(), 2);

    let collected: BTreeMap<u64, u32> = table.iter().collect();
    assert_eq!(collected, BTreeMap::from([(0, 15), (8, 60)]));
}

#[test]
fn doc_len_table_from_map_semantic_equality_and_promotion() {
    let mut map = HashMap::new();
    for id in 0..32u64 {
        map.insert(id, (id as u32 % 10) + 1);
    }
    map.insert(50, 0);
    map.insert(5_000_000, 99);

    let dense_default = DocLenTable::from_map(&map);
    let capped_small = DocLenTable::from_map_with_dense_limit(&map, 16);
    let pure_sparse = DocLenTable::from_map_with_dense_limit(&map, 0);

    assert_eq!(dense_default.len(), map.len());
    assert_eq!(dense_default, capped_small);
    assert_eq!(dense_default, pure_sparse);
    assert_eq!(pure_sparse.dense_slice().len(), 0);
    assert_eq!(pure_sparse.sparse_len(), map.len());
    assert_eq!(capped_small.dense_slice().len(), 16);
    assert_eq!(dense_default.get(50), Some(0));
    assert_eq!(dense_default.get(5_000_000), Some(99));

    // Inserting above initial 1024 cap then growing past 256 docs promotes on update.
    let mut growing = DocLenTable::new();
    assert_eq!(growing.insert(1_100, 25), None);
    assert_eq!(growing.sparse_len(), 1);
    for id in 0..300u64 {
        growing.insert(id, 10);
    }
    assert_eq!(growing.insert(1_100, 30), Some(25));
    assert_eq!(growing.sparse_len(), 0);
    assert_eq!(growing.get(1_100), Some(30));
    assert!(growing.dense_slice().len() <= DEFAULT_MAX_DENSE_DOCS);
}

#[test]
fn wand_bm25_table_matches_hashmap_and_brute_force_across_dense_and_sparse_ids() {
    let mut index = BlockMaxWandIndex::with_default_bm25();

    // Dense prefix spanning multiple 128-doc blocks plus out-of-range sparse IDs.
    for doc_id in 0..600u64 {
        let mut terms = vec![(1u32, 1u32)];
        if doc_id % 4 == 0 {
            terms.push((2, ((doc_id % 3) + 1) as u32));
        }
        if doc_id % 37 == 3 {
            terms.push((3, 5));
        }
        index
            .upsert_bm25_doc(doc_id, &terms, ((doc_id % 30) + 5) as u32)
            .unwrap();
    }
    index
        .upsert_bm25_doc(2_000_000_000, &[(1, 2), (2, 4), (3, 7)], 12)
        .unwrap();
    index
        .upsert_bm25_doc(u64::MAX - 1, &[(2, 3), (3, 9)], 9)
        .unwrap();
    assert!(index.remove_doc(111));

    let full_table = index.doc_len_table();
    let mixed_table = DocLenTable::from_map_with_dense_limit(&index.doc_lens, 256);
    let pure_sparse_table = DocLenTable::from_map_with_dense_limit(&index.doc_lens, 0);
    assert!(full_table.sparse_len() >= 2);
    assert_eq!(mixed_table.dense_slice().len(), 256);
    assert_eq!(pure_sparse_table.dense_slice().len(), 0);

    let queries = [
        vec![(1u32, 1u32), (2, 2), (3, 3)],
        vec![(1, 1), (3, 1)],
        vec![(2, 4)],
    ];

    let mut scratch = WandSearchScratch::new();
    for query in &queries {
        let exact = index.brute_force_bm25(query, 10, |_| true).unwrap();
        let hash_hits = index.search_bm25(query, 10, |_| true).unwrap();
        let table_hits = index
            .search_bm25_with_table(query, &full_table, 10, |_| true)
            .unwrap();
        let mixed_hits = index
            .search_bm25_with_table_and_scratch(query, &mixed_table, 10, |_| true, &mut scratch)
            .unwrap();
        let sparse_hits = index
            .search_bm25_with_table_and_scratch(
                query,
                &pure_sparse_table,
                10,
                |_| true,
                &mut scratch,
            )
            .unwrap();

        assert_eq!(table_hits, hash_hits);
        assert_eq!(mixed_hits, hash_hits);
        assert_eq!(sparse_hits, hash_hits);
        assert_eq!(table_hits.len(), exact.len());
        for (got, exp) in table_hits.iter().zip(exact.iter()) {
            assert_eq!(got.0, exp.0);
            assert!((got.1 - exp.1).abs() < 1e-5);
        }

        // Direct `wand_search_lists_with_scratch` parity for `SparseScoreMode::Bm25Table` vs `Bm25`.
        let list_refs: Vec<(f32, &_)> = query
            .iter()
            .filter_map(|&(tid, qtf)| index.lists.get(&tid).map(|l| (qtf as f32, l)))
            .collect();
        let avg_dl = index.avg_doc_len();
        let params = index.params();
        let num_docs = index.num_docs() as u64;
        let by_map = wand_search_lists_with_scratch(
            &list_refs,
            SparseScoreMode::Bm25 {
                doc_lens: &index.doc_lens,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut scratch,
        );
        let by_table = wand_search_lists_with_scratch(
            &list_refs,
            SparseScoreMode::Bm25Table {
                doc_lens: &mixed_table,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut scratch,
        );
        assert_eq!(by_table, by_map);
    }
}
