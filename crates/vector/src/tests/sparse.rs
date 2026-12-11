#![forbid(unsafe_code)]

use crate::sparse::{
    BLOCK_SIZE, BlockMaxWandIndex, Bm25Params, LinearNorm, SparseScoreMode, WandSearchScratch,
    coalesce_sparse_terms, coalesce_sparse_terms_in_place, coalesce_sparse_terms_into,
    codec::{
        SPARSE_INDEX_MAGIC, decode_posting_block, decode_posting_list, decode_wand_index,
        encode_posting_block, encode_posting_list, encode_wand_index,
    },
    rrf_fuse, rrf_fuse_detailed,
    tokenizer::{term_id, tokenize_for_bm25, tokenize_unicode_cjk, tokenize_unicode_cjk_tokens},
    wand_search_lists_with_scratch, weighted_linear_fuse_with_norm,
};

fn assert_hits_close(got: &[(u64, f32)], exp: &[(u64, f32)]) {
    assert_eq!(got.len(), exp.len());
    for (a, b) in got.iter().zip(exp) {
        assert_eq!(a.0, b.0);
        assert!((a.1 - b.1).abs() < 1e-5, "{} vs {}", a.1, b.1);
    }
}

#[test]
fn tokenizer_unicode_cjk_and_hybrid_fusion() {
    assert_eq!(
        tokenize_unicode_cjk_tokens("Rust 데이터베이스 2026! データベース 数据库"),
        vec![
            "rust", "데이", "이터", "터베", "베이", "이스", "2026", "デー", "ータ", "タベ", "ベー",
            "ース", "数据", "据库"
        ]
    );
    assert_eq!(
        tokenize_unicode_cjk_tokens("ＡＢＣ 木 ａｂｃ"),
        vec!["abc", "木", "abc"]
    );
    let (tfs, dl) = tokenize_for_bm25("Rust rust 데이터베이스 데이");
    assert_eq!(dl, 8);
    assert!(tfs.contains(&(term_id("rust"), 2)) && tfs.contains(&(term_id("데이"), 2)));
    assert_eq!(tokenize_unicode_cjk("Rust rust 데이터베이스 데이"), tfs);

    let dense = vec![(10, 0.05), (20, 0.20), (30, 0.80)];
    let sparse = vec![(20, 12.0), (40, 8.0), (10, 2.0)];
    let rrf = rrf_fuse(&dense, &sparse, 60, 3);
    assert_eq!(rrf.iter().map(|x| x.0).collect::<Vec<_>>(), [20, 10, 40]);
    let det = rrf_fuse_detailed(&dense, &sparse, 60, 4);
    assert_eq!((det[0].dense_rank, det[0].sparse_rank), (Some(2), Some(1)));

    let lin: Vec<(u64, f32)> =
        weighted_linear_fuse_with_norm(&dense, &sparse, 0.6, 0.4, true, LinearNorm::MinMax, 3)
            .into_iter()
            .map(|h| (h.id, h.score))
            .collect();
    assert_eq!((lin[0].0, lin[1].0), (20, 10));
    assert!((lin[0].1 - 0.88).abs() < 1e-5 && (lin[1].1 - 0.60).abs() < 1e-5);

    let deg = weighted_linear_fuse_with_norm(
        &[(1, 5.0), (2, f32::NAN)],
        &[(3, 1.0)],
        1.0,
        1.0,
        false,
        LinearNorm::MinMax,
        5,
    );
    assert!(deg.len() == 3 && deg.iter().all(|h| h.score.is_finite()));
    let rank = weighted_linear_fuse_with_norm(&dense, &sparse, 0.5, 0.5, true, LinearNorm::Rank, 2);
    assert_eq!((rank.len(), rank[0].id), (2, 20));
}

#[test]
fn block_max_wand_bm25_dot_scratch_and_codec() {
    // 1. BM25 parity, block skipping, filtered search, update/remove.
    let mut bm = BlockMaxWandIndex::with_default_bm25();
    for id in 0..1_500u64 {
        let mut terms = vec![(1u32, 1u32)];
        if id % 3 == 0 {
            terms.push((2, 1));
        }
        if id % 17 == 0 {
            terms.push((3, ((id % 4) + 1) as u32));
        }
        if id % 197 == 5 {
            terms.push((4, 6));
        }
        let dl = if id > 1200 {
            120
        } else {
            ((id % 25) + 8) as u32
        };
        bm.upsert_bm25_doc(id, &terms, dl).unwrap();
    }
    bm.upsert_bm25_doc(42, &[(1, 3), (3, 5), (4, 8)], 15)
        .unwrap();
    assert!(bm.remove_doc(17) && !bm.remove_doc(999_999));

    for q in [
        vec![(1, 1), (3, 1), (4, 2)],
        vec![(1, 1), (2, 1), (3, 2)],
        vec![(2, 1), (4, 1)],
    ] {
        let exact = bm.brute_force_bm25(&q, 5, |_| true).unwrap();
        let (wand, st) = bm.search_bm25_with_stats(&q, 5, |_| true).unwrap();
        assert_hits_close(&wand, &exact);
        assert!(st.postings_visited < bm.total_postings() && st.blocks_skipped > 0);
        assert_hits_close(
            &bm.search_bm25(&q, 5, |id| id % 2 == 0).unwrap(),
            &bm.brute_force_bm25(&q, 5, |id| id % 2 == 0).unwrap(),
        );
    }

    // 2. Sparse dot parity + reverse insertion + scratch reuse + invalid weights.
    let mut dot = BlockMaxWandIndex::new(Bm25Params::from_millis(1200, 750).unwrap()).unwrap();
    for id in 0..1_200u64 {
        let mut sv = vec![(10u32, 0.2 + ((id % 5) as f32) * 0.05)];
        if id % 2 == 0 {
            sv.push((20, 0.4 + ((id % 7) as f32) * 0.1));
        }
        if id % 131 == 3 {
            sv.push((30, 3.5));
        }
        dot.upsert_doc(if id < 300 { 299 - id } else { id }, &sv, 10)
            .unwrap();
    }
    assert!(
        dot.upsert_doc(1, &[(10, -1.0)], 5).is_err()
            && dot.upsert_doc(1, &[(10, f32::NAN)], 5).is_err()
    );
    let dq = [(10u32, 1.0f32), (20, 1.5), (30, 2.0)];
    let (wand, st) = dot.search_sparse_dot_with_stats(&dq, 8, |_| true).unwrap();
    assert_hits_close(
        &wand,
        &dot.brute_force_sparse_dot(&dq, 8, |_| true).unwrap(),
    );
    assert!(st.blocks_skipped > 0 && st.postings_visited < dot.total_postings());
    assert!(dot.search_sparse_dot(&dq, 0, |_| true).unwrap().is_empty());

    let mut sc = WandSearchScratch::new();
    assert_eq!(sc.reserved_bytes(), 0);
    let bq1 = [(1u32, 1u32), (1, 1), (3, 2)];
    assert_eq!(
        bm.search_bm25_with_scratch(&bq1, 6, |_| true, &mut sc)
            .unwrap(),
        bm.search_bm25(&bq1, 6, |_| true).unwrap()
    );
    assert!(sc.last_stats().docs_scored > 0 && sc.reserved_bytes() > 0);
    assert_eq!(
        bm.search_bm25_with_scratch(&[(2, 3), (1, 1)], 4, |id| id % 2 == 0, &mut sc)
            .unwrap(),
        bm.search_bm25(&[(2, 3), (1, 1)], 4, |id| id % 2 == 0)
            .unwrap()
    );
    let dot_q = [(10u32, 0.5f32), (10, 0.5), (30, 2.0)];
    let exp_dot = dot.search_sparse_dot(&dot_q, 5, |_| true).unwrap();
    assert_eq!(
        dot.search_sparse_dot_with_scratch(&dot_q, 5, |_| true, &mut sc)
            .unwrap(),
        exp_dot
    );
    let refs = [(1.0f32, &dot.lists[&10]), (2.0f32, &dot.lists[&30])];
    assert_eq!(
        wand_search_lists_with_scratch(&refs, SparseScoreMode::Dot, 5, |_| true, &mut sc),
        exp_dot
    );
    assert!(
        dot.search_sparse_dot_with_scratch(&[(10, -0.1)], 5, |_| true, &mut sc)
            .is_err()
    );
    assert!(
        dot.search_sparse_dot_with_scratch(&[(10, f32::NAN)], 0, |_| true, &mut sc)
            .is_err()
    );

    // 3. Block / list / full-index codec roundtrip & tamper checks (including an empty-text doc).
    let mut cidx = BlockMaxWandIndex::with_default_bm25();
    for id in 0..300u64 {
        let (tfs, dl) = tokenize_for_bm25(if id == 0 {
            ""
        } else if id % 15 == 0 {
            "distributed vector database sparse bm25"
        } else {
            "distributed storage engine"
        });
        cidx.upsert_bm25_doc(id, &tfs, dl).unwrap();
    }
    let (&tid, list) = cidx.lists.iter().max_by_key(|(_, l)| l.doc_freq).unwrap();
    assert_eq!(list.blocks[0].len(), BLOCK_SIZE);
    model::binary::assert_sealed_codec_contract(
        &list.blocks[0],
        model::binary::Magic::VectorSparseBlock,
        encode_posting_block,
        decode_posting_block,
    );
    let list_entry = (tid, list.clone());
    model::binary::assert_sealed_codec_contract(
        &list_entry,
        model::binary::Magic::VectorSparseList,
        |(term_id, posting_list)| encode_posting_list(*term_id, posting_list),
        decode_posting_list,
    );
    let ib = encode_wand_index(&cidx).unwrap();
    assert_eq!(&ib[..8], &SPARSE_INDEX_MAGIC);
    let dec = decode_wand_index(&ib).unwrap();
    assert_eq!(dec, cidx);
    let tq = tokenize_unicode_cjk("vector sparse bm25");
    assert_eq!(
        (dec.num_docs(), dec.total_postings()),
        (cidx.num_docs(), cidx.total_postings())
    );
    assert_eq!(
        dec.search_bm25(&tq, 5, |_| true).unwrap(),
        cidx.search_bm25(&tq, 5, |_| true).unwrap()
    );
    model::binary::assert_sealed_codec_contract(
        &cidx,
        model::binary::Magic::VectorSparseIndex,
        encode_wand_index,
        decode_wand_index,
    );
}

#[test]
fn sparse_index_codec_roundtrip_empty_single_and_mixed_corpora() {
    // Empty index round-trip.
    let empty_index = BlockMaxWandIndex::with_default_bm25();
    model::binary::assert_sealed_codec_contract(
        &empty_index,
        model::binary::Magic::VectorSparseIndex,
        encode_wand_index,
        decode_wand_index,
    );

    // Empty-term-only corpus via empty text, punctuation-only text, zero tf, and zero dot weights.
    let mut empty_terms = BlockMaxWandIndex::with_default_bm25();
    let (tfs_blank, dl_blank) = tokenize_for_bm25("");
    empty_terms
        .upsert_bm25_doc(1, &tfs_blank, dl_blank)
        .unwrap();
    let (tfs_punct, dl_punct) = tokenize_for_bm25("   !@#$%^&*()   ");
    empty_terms
        .upsert_bm25_doc(2, &tfs_punct, dl_punct)
        .unwrap();
    empty_terms.upsert_bm25_doc(3, &[(42, 0)], 5).unwrap();
    empty_terms.upsert_doc(4, &[], 0).unwrap();
    empty_terms.upsert_doc(5, &[(7, 0.0)], 4).unwrap();
    assert_eq!(
        (empty_terms.num_docs(), empty_terms.total_postings()),
        (5, 0)
    );
    assert!(empty_terms.doc_terms.is_empty());

    let empty_bytes = encode_wand_index(&empty_terms).unwrap();
    let mut empty_decoded = decode_wand_index(&empty_bytes).unwrap();
    assert_eq!(empty_decoded, empty_terms);
    assert_eq!(encode_wand_index(&empty_decoded).unwrap(), empty_bytes);
    model::binary::assert_sealed_codec_contract(
        &empty_terms,
        model::binary::Magic::VectorSparseIndex,
        encode_wand_index,
        decode_wand_index,
    );

    // Verify wire layout stability for the GJSIDX01 v1 frame (magic + v1 header + sorted doc_lens + BLAKE3).
    let expected_empty_bytes =
        model::binary::seal_blake3_frame_with(&SPARSE_INDEX_MAGIC, 56 + 5 * 12, |out| {
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&1.2f32.to_le_bytes());
            out.extend_from_slice(&0.75f32.to_le_bytes());
            out.extend_from_slice(&(1u64 + 1 + 5 + 1 + 4).to_le_bytes());
            out.extend_from_slice(&5u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            for (doc_id, dl) in [(1u64, 1u32), (2, 1), (3, 5), (4, 1), (5, 4)] {
                out.extend_from_slice(&doc_id.to_le_bytes());
                out.extend_from_slice(&dl.to_le_bytes());
            }
            Ok::<(), crate::Error>(())
        })
        .unwrap();
    assert_eq!(empty_bytes, expected_empty_bytes);

    // Post-decode CRUD parity on empty-term docs.
    assert!(empty_terms.remove_doc(3) && empty_decoded.remove_doc(3));
    assert!(!empty_terms.remove_doc(3) && !empty_decoded.remove_doc(3));
    assert_eq!(empty_decoded, empty_terms);

    // Single-term corpus round-trip.
    let mut single_term = BlockMaxWandIndex::with_default_bm25();
    let (tfs_single, dl_single) = tokenize_for_bm25("rust");
    single_term
        .upsert_bm25_doc(10, &tfs_single, dl_single)
        .unwrap();
    model::binary::assert_sealed_codec_contract(
        &single_term,
        model::binary::Magic::VectorSparseIndex,
        encode_wand_index,
        decode_wand_index,
    );

    // Mixed corpus with empty-term, single-term, multi-term docs, and transitions between empty/non-empty.
    let mut mixed = BlockMaxWandIndex::with_default_bm25();
    mixed.upsert_bm25_doc(1, &[], 0).unwrap();
    mixed.upsert_bm25_doc(2, &[(10, 2)], 2).unwrap();
    mixed.upsert_bm25_doc(3, &[(10, 1), (20, 3)], 6).unwrap();
    mixed.upsert_doc(4, &[(30, 0.0)], 3).unwrap();
    // Overwrite non-empty doc -> empty-term doc; old doc_terms entry must be purged.
    mixed.upsert_bm25_doc(5, &[(10, 4), (40, 2)], 8).unwrap();
    mixed.upsert_bm25_doc(5, &[], 2).unwrap();
    // Overwrite empty-term doc -> non-empty doc.
    mixed.upsert_bm25_doc(6, &[], 1).unwrap();
    mixed.upsert_bm25_doc(6, &[(20, 1), (50, 2)], 5).unwrap();
    assert!(!mixed.doc_terms.contains_key(&1));
    assert!(!mixed.doc_terms.contains_key(&4));
    assert!(!mixed.doc_terms.contains_key(&5));
    assert_eq!(mixed.doc_terms.get(&6), Some(&vec![20, 50]));

    let mixed_bytes = encode_wand_index(&mixed).unwrap();
    let mut mixed_decoded = decode_wand_index(&mixed_bytes).unwrap();
    assert_eq!(mixed_decoded, mixed);
    assert_eq!(encode_wand_index(&mixed_decoded).unwrap(), mixed_bytes);
    model::binary::assert_sealed_codec_contract(
        &mixed,
        model::binary::Magic::VectorSparseIndex,
        encode_wand_index,
        decode_wand_index,
    );

    // Search and mutation parity after round-trip.
    let bm25_q = [(10u32, 1u32), (20, 2)];
    assert_eq!(
        mixed_decoded.search_bm25(&bm25_q, 5, |_| true).unwrap(),
        mixed.search_bm25(&bm25_q, 5, |_| true).unwrap()
    );
    let dot_q = [(20u32, 1.5f32), (50, 0.5)];
    assert_eq!(
        mixed_decoded
            .search_sparse_dot(&dot_q, 5, |_| true)
            .unwrap(),
        mixed.search_sparse_dot(&dot_q, 5, |_| true).unwrap()
    );
    assert!(mixed.remove_doc(5) && mixed_decoded.remove_doc(5));
    assert!(mixed.remove_doc(3) && mixed_decoded.remove_doc(3));
    assert_eq!(mixed_decoded, mixed);
}

#[test]
fn sparse_term_coalescer_validation_determinism_and_scratch_reuse() {
    // Empty and zero/-0.0 weights drop cleanly.
    assert_eq!(coalesce_sparse_terms([]).unwrap(), Vec::new());
    assert_eq!(
        coalesce_sparse_terms([(1, 0.0), (2, -0.0), (1, 0.0)]).unwrap(),
        Vec::new()
    );

    // Shuffled inputs with order-sensitive floating-point weights must produce bit-identical
    // sorted unique results across all entrypoints (owned, scratch-into, in-place).
    let perm_a = [
        (30, 0.0),
        (10, 1.0f32),
        (10, 5e-8),
        (2, 0.25),
        (10, 5e-8),
        (2, 0.75),
        (7, -0.0),
    ];
    let perm_b = [
        (2, 0.75),
        (10, 5e-8),
        (10, 1.0f32),
        (30, -0.0),
        (2, 0.25),
        (10, 5e-8),
    ];
    let perm_c = [(10, 5e-8), (10, 5e-8), (10, 1.0f32), (2, 0.25), (2, 0.75)];
    let res_a = coalesce_sparse_terms(perm_a).unwrap();
    let res_b = coalesce_sparse_terms(perm_b).unwrap();
    let res_c = coalesce_sparse_terms(perm_c).unwrap();
    assert_eq!(res_a.len(), 2);
    assert_eq!(res_a[0].0, 2);
    assert_eq!(res_a[1].0, 10);
    assert_eq!(res_a[0].1.to_bits(), 1.0f32.to_bits());
    // Ascending accumulation: (5e-8 + 5e-8) + 1.0 = 1.0000001 (deterministic across all permutations).
    assert_eq!(res_a[1].1.to_bits(), res_b[1].1.to_bits());
    assert_eq!(res_a[1].1.to_bits(), res_c[1].1.to_bits());
    assert!(res_a[1].1 > 1.0);

    // Scratch reuse: capacity is retained across calls and cleared on error.
    let mut scratch = Vec::with_capacity(16);
    let init_cap = scratch.capacity();
    coalesce_sparse_terms_into(perm_a, &mut scratch).unwrap();
    assert_eq!(scratch, res_a);
    assert_eq!(scratch.capacity(), init_cap);

    let mut in_place = perm_b.to_vec();
    coalesce_sparse_terms_in_place(&mut in_place).unwrap();
    assert_eq!(in_place, res_a);

    for bad in [
        &[(1, -0.001)][..],
        &[(1, 1.0), (2, f32::NAN)][..],
        &[(1, f32::INFINITY)][..],
        &[(1, f32::NEG_INFINITY)][..],
        &[(5, f32::MAX), (5, f32::MAX)][..],
    ] {
        scratch.clear();
        scratch.push((99, 1.0));
        assert!(matches!(
            coalesce_sparse_terms_into(bad.iter().copied(), &mut scratch),
            Err(crate::Error::InvalidArgument(_))
        ));
        assert!(scratch.is_empty(), "scratch must be cleared on error");

        let mut buf = bad.to_vec();
        assert!(matches!(
            coalesce_sparse_terms_in_place(&mut buf),
            Err(crate::Error::InvalidArgument(_))
        ));
        assert!(buf.is_empty(), "in-place buffer must be cleared on error");
    }

    // WAND upsert + query parity across shuffled/repeated/zero-weight inputs and overflow guard.
    let mut idx_a = BlockMaxWandIndex::with_default_bm25();
    let mut idx_b = BlockMaxWandIndex::with_default_bm25();
    idx_a.upsert_doc(1, &perm_a, 4).unwrap();
    idx_b.upsert_doc(1, &perm_b, 4).unwrap();
    assert_eq!(idx_a, idx_b);
    assert!(matches!(
        idx_a.upsert_doc(2, &[(10, f32::MAX), (10, f32::MAX)], 2),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        idx_a.search_sparse_dot(&[(10, f32::MAX), (10, f32::MAX)], 5, |_| true),
        Err(crate::Error::InvalidArgument(_))
    ));
    let mut wand_sc = WandSearchScratch::new();
    let hits_a = idx_a
        .search_sparse_dot_with_scratch(&perm_a, 5, |_| true, &mut wand_sc)
        .unwrap();
    let hits_b = idx_b
        .search_sparse_dot_with_scratch(&perm_b, 5, |_| true, &mut wand_sc)
        .unwrap();
    let brute = idx_a.brute_force_sparse_dot(&perm_c, 5, |_| true).unwrap();
    assert_eq!(hits_a.len(), 1);
    assert_eq!(hits_a[0].0, hits_b[0].0);
    assert_eq!(hits_a[0].1.to_bits(), hits_b[0].1.to_bits());
    assert_eq!(hits_a[0].1.to_bits(), brute[0].1.to_bits());
}
