#![forbid(unsafe_code)]

use crate::sparse::{
    BLOCK_SIZE, BlockMaxWandIndex, Bm25Params, LinearNorm, SparseScoreMode, WandSearchScratch,
    codec::{
        SPARSE_BLOCK_MAGIC, SPARSE_INDEX_MAGIC, SPARSE_LIST_MAGIC, decode_posting_block,
        decode_posting_list, decode_wand_index, encode_posting_block, encode_posting_list,
        encode_wand_index,
    },
    rrf_fuse, rrf_fuse_detailed,
    tokenizer::{term_id, tokenize_for_bm25, tokenize_unicode_cjk, tokenize_unicode_cjk_tokens},
    wand_search_lists_with_scratch, weighted_linear_fuse, weighted_linear_fuse_with_norm,
};

#[test]
fn tokenizer_unicode_and_cjk_2grams_are_deterministic() {
    let tokens = tokenize_unicode_cjk_tokens("Rust 데이터베이스 2026! データベース 数据库");
    assert_eq!(
        tokens,
        vec![
            "rust", "데이", "이터", "터베", "베이", "이스", "2026", "デー", "ータ", "タベ", "ベー",
            "ース", "数据", "据库",
        ]
    );

    // Fullwidth ASCII normalization + single-char CJK fallback + term frequency aggregation.
    let single_cjk = tokenize_unicode_cjk_tokens("ＡＢＣ 木 ａｂｃ");
    assert_eq!(single_cjk, vec!["abc", "木", "abc"]);

    let (tfs, doc_len) = tokenize_for_bm25("Rust rust 데이터베이스 데이");
    assert_eq!(doc_len, 8);
    let rust_id = term_id("rust");
    let dei_id = term_id("데이");
    assert_eq!(
        tfs.iter().find(|&&(id, _)| id == rust_id).copied(),
        Some((rust_id, 2))
    );
    assert_eq!(
        tfs.iter().find(|&&(id, _)| id == dei_id).copied(),
        Some((dei_id, 2))
    );
    assert_eq!(tokenize_unicode_cjk("Rust rust 데이터베이스 데이"), tfs);
}

#[test]
fn block_max_wand_bm25_matches_brute_force_and_skips_blocks() {
    let mut index = BlockMaxWandIndex::with_default_bm25();
    let total_docs = 1_500u64; // > 11 blocks of 128 postings per common term

    // Insert high-frequency filler docs first (short doc_len) and later insert long docs so
    // avg_doc_len INCREASES after early blocks were built, testing upper-bound soundness.
    for doc_id in 0..total_docs {
        let mut terms = vec![(1u32, 1u32)]; // common term across all docs
        if doc_id % 3 == 0 {
            terms.push((2, 1));
        }
        if doc_id % 17 == 0 {
            terms.push((3, ((doc_id % 4) + 1) as u32));
        }
        if doc_id % 197 == 5 {
            terms.push((4, 6));
        }
        let doc_len = if doc_id > 1200 {
            120
        } else {
            ((doc_id % 25) + 8) as u32
        };
        index.upsert_bm25_doc(doc_id, &terms, doc_len).unwrap();
    }

    // Also test out-of-order upsert + update + remove.
    index
        .upsert_bm25_doc(42, &[(1, 3), (3, 5), (4, 8)], 15)
        .unwrap();
    assert!(index.remove_doc(17));
    assert!(!index.remove_doc(999_999));

    let queries = [
        vec![(1, 1), (3, 1), (4, 2)],
        vec![(1, 1), (2, 1), (3, 2)],
        vec![(2, 1), (4, 1)],
    ];

    for query in &queries {
        let exact = index.brute_force_bm25(query, 5, |_| true).unwrap();
        let (wand, stats) = index.search_bm25_with_stats(query, 5, |_| true).unwrap();
        assert_eq!(wand.len(), exact.len());
        for (w, e) in wand.iter().zip(exact.iter()) {
            assert_eq!(w.0, e.0, "doc_id mismatch for query {query:?}");
            assert!(
                (w.1 - e.1).abs() < 1e-5,
                "score mismatch for doc {}: {} vs {}",
                w.0,
                w.1,
                e.1
            );
        }
        assert!(
            stats.postings_visited < index.total_postings(),
            "expected WAND to visit fewer postings than total ({} vs {})",
            stats.postings_visited,
            index.total_postings()
        );
        assert!(
            stats.blocks_skipped > 0,
            "expected block skips on multi-block corpus for query {query:?}"
        );

        // Filtered query parity.
        let exact_f = index.brute_force_bm25(query, 5, |id| id % 2 == 0).unwrap();
        let wand_f = index.search_bm25(query, 5, |id| id % 2 == 0).unwrap();
        assert_eq!(wand_f.len(), exact_f.len());
        for (w, e) in wand_f.iter().zip(exact_f.iter()) {
            assert_eq!(w.0, e.0);
            assert!((w.1 - e.1).abs() < 1e-5);
        }
    }
}

#[test]
fn block_max_wand_sparse_dot_matches_brute_force_and_skips_blocks() {
    let mut index = BlockMaxWandIndex::new(Bm25Params::from_millis(1200, 750).unwrap()).unwrap();
    for doc_id in 0..1_200u64 {
        let mut sv = vec![(10u32, 0.2 + ((doc_id % 5) as f32) * 0.05)];
        if doc_id % 2 == 0 {
            sv.push((20, 0.4 + ((doc_id % 7) as f32) * 0.1));
        }
        if doc_id % 131 == 3 {
            sv.push((30, 3.5));
        }
        // Reverse insertion order on a subset to exercise block splitting.
        let id = if doc_id < 300 { 299 - doc_id } else { doc_id };
        index.upsert_doc(id, &sv, 10).unwrap();
    }

    assert!(index.upsert_doc(1, &[(10, -1.0)], 5).is_err());
    assert!(index.upsert_doc(1, &[(10, f32::NAN)], 5).is_err());

    let query = vec![(10u32, 1.0f32), (20, 1.5), (30, 2.0)];
    let exact = index.brute_force_sparse_dot(&query, 8, |_| true).unwrap();
    let (wand, stats) = index
        .search_sparse_dot_with_stats(&query, 8, |_| true)
        .unwrap();
    assert_eq!(wand.len(), exact.len());
    for (w, e) in wand.iter().zip(exact.iter()) {
        assert_eq!(w.0, e.0);
        assert!((w.1 - e.1).abs() < 1e-5);
    }
    assert!(stats.blocks_skipped > 0);
    assert!(stats.postings_visited < index.total_postings());
    assert_eq!(
        index.search_sparse_dot(&query, 0, |_| true).unwrap(),
        vec![]
    );
}

#[test]
fn sparse_codec_roundtrip_and_corruption_checks() {
    let mut index = BlockMaxWandIndex::with_default_bm25();
    for doc_id in 0..300u64 {
        let (tfs, dl) = tokenize_for_bm25(if doc_id % 15 == 0 {
            "distributed vector database sparse bm25"
        } else {
            "distributed storage engine"
        });
        index.upsert_bm25_doc(doc_id, &tfs, dl).unwrap();
    }

    // Block round-trip (select a dense term spanning >1 block of 128 postings)
    let first_term = index
        .lists
        .iter()
        .max_by_key(|(_, l)| l.doc_freq)
        .map(|(&tid, _)| tid)
        .unwrap();
    let list = &index.lists[&first_term];
    assert_eq!(list.blocks[0].len(), BLOCK_SIZE);
    let blk_bytes = encode_posting_block(&list.blocks[0]).unwrap();
    assert_eq!(&blk_bytes[0..8], &SPARSE_BLOCK_MAGIC);
    let blk_dec = decode_posting_block(&blk_bytes).unwrap();
    assert_eq!(blk_dec, list.blocks[0]);

    // List round-trip
    let list_bytes = encode_posting_list(first_term, list).unwrap();
    assert_eq!(&list_bytes[0..8], &SPARSE_LIST_MAGIC);
    let (dec_tid, dec_list) = decode_posting_list(&list_bytes).unwrap();
    assert_eq!(dec_tid, first_term);
    assert_eq!(&dec_list, list);

    // Full index round-trip
    let idx_bytes = encode_wand_index(&index).unwrap();
    assert_eq!(&idx_bytes[0..8], &SPARSE_INDEX_MAGIC);
    let dec_idx = decode_wand_index(&idx_bytes).unwrap();
    assert_eq!(dec_idx.num_docs(), index.num_docs());
    assert_eq!(dec_idx.total_postings(), index.total_postings());

    let q = tokenize_unicode_cjk("vector sparse bm25");
    assert_eq!(
        dec_idx.search_bm25(&q, 5, |_| true).unwrap(),
        index.search_bm25(&q, 5, |_| true).unwrap()
    );

    // Tamper check
    let mut tampered = idx_bytes.clone();
    tampered[15] ^= 0xFF;
    assert!(decode_wand_index(&tampered).is_err());
    assert!(decode_posting_list(&list_bytes[..list_bytes.len() - 1]).is_err());
}

#[test]
fn hybrid_rrf_and_weighted_linear_fusion_behave_safely() {
    let dense = vec![(10, 0.05), (20, 0.20), (30, 0.80)];
    let sparse = vec![(20, 12.0), (40, 8.0), (10, 2.0)];

    let rrf = rrf_fuse(&dense, &sparse, 60, 3);
    assert_eq!(rrf.len(), 3);
    // Doc 10: 1/61 + 1/63; Doc 20: 1/62 + 1/61 -> Doc 20 wins.
    assert_eq!(rrf[0].0, 20);
    assert_eq!(rrf[1].0, 10);
    assert_eq!(rrf[2].0, 40);

    let detailed = rrf_fuse_detailed(&dense, &sparse, 60, 4);
    assert_eq!(detailed[0].dense_rank, Some(2));
    assert_eq!(detailed[0].sparse_rank, Some(1));

    // Distance-mode linear fusion: doc 10 has dense_norm=1.0, sparse_norm=0.0 -> 0.6*1 + 0.4*0 = 0.6
    // doc 20 has dense_norm=(0.8-0.2)/0.75=0.8, sparse_norm=1.0 -> 0.6*0.8 + 0.4*1.0 = 0.88
    let linear = weighted_linear_fuse(&dense, &sparse, 0.6, 0.4, true, 3);
    assert_eq!(linear[0].0, 20);
    assert!((linear[0].1 - 0.88).abs() < 1e-5);
    assert_eq!(linear[1].0, 10);
    assert!((linear[1].1 - 0.60).abs() < 1e-5);

    // Equal/single-score and NaN resilience
    let degenerate = weighted_linear_fuse_with_norm(
        &[(1, 5.0), (2, f32::NAN)],
        &[(3, 1.0)],
        1.0,
        1.0,
        false,
        LinearNorm::MinMax,
        5,
    );
    assert_eq!(degenerate.len(), 3);
    assert!(degenerate.iter().all(|h| h.score.is_finite()));

    let rank_fused =
        weighted_linear_fuse_with_norm(&dense, &sparse, 0.5, 0.5, true, LinearNorm::Rank, 2);
    assert_eq!(rank_fused.len(), 2);
    assert_eq!(rank_fused[0].id, 20);
}

#[test]
fn wand_search_scratch_reuses_buffers_across_bm25_and_dot_queries() {
    let mut index = BlockMaxWandIndex::with_default_bm25();
    for doc_id in 0..500u64 {
        let mut terms = vec![(1u32, 1.0f32 + (doc_id % 3) as f32)];
        if doc_id % 5 == 0 {
            terms.push((2, 2.5));
        }
        if doc_id % 17 == 1 {
            terms.push((3, 4.0));
        }
        index
            .upsert_doc(doc_id, &terms, 10 + (doc_id % 8) as u32)
            .unwrap();
    }

    let mut scratch = WandSearchScratch::new();
    assert_eq!(scratch.reserved_bytes(), 0);

    // Duplicate query terms + BM25 scratch reuse across multiple queries.
    let bm25_q1 = [(1u32, 1u32), (1, 1), (3, 2)];
    let bm25_q2 = [(2u32, 3u32), (1, 1)];
    let expected1 = index.search_bm25(&bm25_q1, 6, |_| true).unwrap();
    let got1 = index
        .search_bm25_with_scratch(&bm25_q1, 6, |_| true, &mut scratch)
        .unwrap();
    assert_eq!(got1, expected1);
    assert!(scratch.last_stats().docs_scored > 0);
    assert!(scratch.reserved_bytes() > 0);

    let expected2 = index.search_bm25(&bm25_q2, 4, |id| id % 2 == 0).unwrap();
    let got2 = index
        .search_bm25_with_scratch(&bm25_q2, 4, |id| id % 2 == 0, &mut scratch)
        .unwrap();
    assert_eq!(got2, expected2);

    // Sparse dot + list-slice helper + invalid query weight fail-closed check.
    let dot_q = [(1u32, 0.5f32), (1, 0.5), (3, 2.0)];
    let expected_dot = index.search_sparse_dot(&dot_q, 5, |_| true).unwrap();
    let got_dot = index
        .search_sparse_dot_with_scratch(&dot_q, 5, |_| true, &mut scratch)
        .unwrap();
    assert_eq!(got_dot, expected_dot);

    let list_refs = [(1.0f32, &index.lists[&1]), (2.0f32, &index.lists[&3])];
    let got_lists =
        wand_search_lists_with_scratch(&list_refs, SparseScoreMode::Dot, 5, |_| true, &mut scratch);
    assert_eq!(got_lists, expected_dot);

    assert!(
        index
            .search_sparse_dot_with_scratch(&[(1, -0.1)], 5, |_| true, &mut scratch)
            .is_err()
    );
    assert!(
        index
            .search_sparse_dot_with_scratch(&[(1, f32::NAN)], 0, |_| true, &mut scratch)
            .is_err()
    );
}
