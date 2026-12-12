use super::{
    LegExecCtx, constraint_from_plan,
    dense::{GroupMatchScratch, match_list_group_candidates},
    sparse::{SparseLegInput, run_sparse_leg},
};
use crate::{
    engine::hybrid_search::{
        HybridSearchScratch,
        fusion::{FilterConstraint, FilterStage},
    },
    test_support::{del, put, simple_schema, temp_engine, tkey},
};
use contracts::table::{
    AttributeValue, SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableId,
};
use model::Result;
use std::collections::{BTreeMap, HashMap};
use vector::{
    DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadIndex, PayloadPredicate, PayloadValue,
    plan_filter,
    sparse::{
        BlockMaxWandIndex, Bm25Params, WandSearchScratch, tokenize_for_bm25, tokenize_unicode_cjk,
    },
    spfresh::{PostingListId, VectorRecordId},
};

#[test]
fn grouped_candidate_matching() {
    let lists: HashMap<PostingListId, Vec<VectorRecordId>> = HashMap::from([
        (1, vec![109, 102, 105, 100, 107, 102, 101, 108, 103, 104]),
        (2, vec![204, 201, 203, 202, 200]),
        (4, vec![]),
    ]);
    let mut pending = vec![
        (10, 1, 102),
        (11, 1, 999),
        (12, 1, 104),
        (13, 1, 109),
        (14, 1, 102),
        (20, 2, 203),
        (21, 2, 299),
        (40, 4, 400),
    ];
    pending.sort_unstable_by_key(|&(_, lid, _)| lid);
    let (mut exp_t, mut exp_d, mut act_t, mut act_d) = (vec![], vec![], vec![], vec![]);
    for &(doc, lid, rid) in &pending {
        if let Some(s) = lists
            .get(&lid)
            .and_then(|v| v.iter().position(|&id| id == rid))
        {
            exp_t.push((lid, s, rid));
            exp_d.push(doc);
        }
    }
    let (mut scratch, mut start) = (GroupMatchScratch::default(), 0);
    while start < pending.len() {
        let lid = pending[start].1;
        let end = pending[start..].partition_point(|&(_, l, _)| l == lid) + start;
        if let Some(rids) = lists.get(&lid) {
            match_list_group_candidates(
                &pending[start..end],
                rids,
                &mut scratch,
                &mut act_t,
                &mut act_d,
            );
        }
        start = end;
    }
    assert_eq!((&act_t, &act_d), (&exp_t, &exp_d));
}

#[test]
fn sparse_scores_and_length_scans_follow_snapshot_versions() -> Result<()> {
    for metric in [
        SparseMetric::DotProduct,
        SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
    ] {
        check_sparse_versions(metric)?;
    }
    Ok(())
}

fn check_sparse_versions(metric: SparseMetric) -> Result<()> {
    use crate::engine::hybrid::cache::SPARSE_LENGTH_SCANS;

    let (_dir, store, engine) = temp_engine("sparse-doclen.img")?;
    let tid = TableId(31);
    let spec = SparseIndexSpec {
        name: "body_terms".into(),
        attribute: "body".into(),
        metric,
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    };
    let mut schema = simple_schema(tid, "sparse_parity", "pk", false);
    schema.sparse_indexes.push(spec.clone());
    engine.create_table(&schema)?;
    let mut docs = BTreeMap::new();
    for (id, body) in [
        (1, Some("rust storage engine")),
        (2, Some("rust engine fast storage durable raft")),
        (3, Some("storage engine consensus")),
        (1, Some("rust rust rust")),
        (2, None),
        (1, None),
        (3, None),
    ] {
        let pk = format!("d{id}");
        if let Some(body) = body {
            put(
                &engine,
                tid,
                BTreeMap::from([
                    ("pk".into(), AttributeValue::S(pk)),
                    ("body".into(), AttributeValue::S(body.into())),
                ]),
            )?;
            docs.insert(id, body);
        } else {
            del(&engine, tid, tkey(&pk, None))?;
            docs.remove(&id);
        }
        let mut wand = BlockMaxWandIndex::new(Bm25Params::from_millis(1200, 750)?)?;
        for (&doc, text) in &docs {
            let (tf, total) = tokenize_for_bm25(text);
            wand.upsert_bm25_doc(doc, &tf, total.max(1))?;
        }
        let snap = store.snapshot()?;
        let ctx = LegExecCtx {
            engine: &engine,
            snap: &snap,
            table_id: tid,
        };
        let before = SPARSE_LENGTH_SCANS.get();
        // Invalid weights must fail before a cold or invalidated index is opened.
        let invalid = run_sparse_leg(
            &ctx,
            SparseLegInput {
                spec: &spec,
                text_query: None,
                sparse_vector: Some(&[(1, f32::NAN)]),
                top_k: 10,
            },
            &FilterStage::Unfiltered,
            &mut HybridSearchScratch::new(),
        );
        assert!(matches!(invalid, Err(model::Error::InvalidArgument(_))));
        assert_eq!(SPARSE_LENGTH_SCANS.get(), before);
        for query in ["rust", "rust storage", "missing"] {
            let got = run_sparse_leg(
                &ctx,
                SparseLegInput {
                    spec: &spec,
                    text_query: Some(query),
                    sparse_vector: None,
                    top_k: 10,
                },
                &FilterStage::Unfiltered,
                &mut HybridSearchScratch::new(),
            )?;
            let terms = tokenize_unicode_cjk(query);
            let exp = match metric {
                SparseMetric::Bm25 { .. } => wand.search_bm25_with_table_and_scratch(
                    &terms,
                    &wand.doc_len_table(),
                    10,
                    |_| true,
                    &mut WandSearchScratch::new(),
                )?,
                SparseMetric::DotProduct => {
                    let weights: Vec<_> =
                        terms.iter().map(|&(term, tf)| (term, tf as f32)).collect();
                    wand.search_sparse_dot(&weights, 10, |_| true)?
                }
            };
            assert_eq!(got.len(), exp.len(), "{metric:?} {query}");
            for ((actual_id, score), (expected_id, expected)) in got.iter().zip(exp) {
                assert_eq!(*actual_id, expected_id);
                assert!(
                    (score - expected).abs() < 1e-5,
                    "{metric:?} {query} {score} != {expected}"
                );
            }
        }
        assert_eq!(
            SPARSE_LENGTH_SCANS.get() - before,
            usize::from(matches!(metric, SparseMetric::Bm25 { .. }))
        );
    }
    Ok(())
}

#[test]
fn exact_payload_constraint_moves_planned_ids_without_allocation() -> Result<()> {
    let mut index = PayloadIndex::new();
    for id in 0..1_000 {
        let tier = match id {
            0 => "one",
            1..=256 => "exact_limit",
            257..=513 => "bitmap",
            _ => "common",
        };
        index.upsert_doc(id, &[("tier", PayloadValue::Keyword(tier.into()))])?;
    }
    for (tier, lower, upper) in [("missing", 0, 0), ("one", 0, 1), ("exact_limit", 1, 257)] {
        let predicate = PayloadPredicate::Eq {
            attribute: "tier".into(),
            value: PayloadValue::Keyword(tier.into()),
        };
        let planned = plan_filter(&index, &predicate, OptimizerConfig::default())?;
        let count = (upper - lower) as usize;
        assert_eq!(
            (planned.plan, planned.matched_count, planned.selectivity_bps),
            (
                FilterExecutionPlan::PreFilterExact,
                count,
                (count * 10) as u32
            ),
        );
        let DocIdSet::Sorted(ids) = &planned.matches else {
            panic!("expected sorted IDs");
        };
        let allocation = (ids.as_ptr(), ids.capacity());
        let FilterConstraint::ExactIds(ids) = constraint_from_plan(planned) else {
            panic!("expected exact IDs");
        };
        assert_eq!((ids.as_ptr(), ids.capacity()), allocation);
        assert!(ids.iter().copied().eq(lower..upper));
    }
    let predicate = PayloadPredicate::Eq {
        attribute: "tier".into(),
        value: PayloadValue::Keyword("bitmap".into()),
    };
    let planned = plan_filter(&index, &predicate, OptimizerConfig::default())?;
    assert_eq!(
        (planned.plan, planned.matched_count, planned.selectivity_bps),
        (FilterExecutionPlan::PostFilterIvfBitmap, 257, 2_570),
    );
    let FilterConstraint::Bitmap(bitmap) = constraint_from_plan(planned) else {
        panic!("expected bitmap");
    };
    assert_eq!(bitmap.len(), 257);
    assert!(
        !bitmap.contains(256)
            && bitmap.contains(257)
            && bitmap.contains(513)
            && !bitmap.contains(514)
    );
    Ok(())
}
