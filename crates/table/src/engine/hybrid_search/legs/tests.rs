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
    test_support::{put, simple_schema, temp_engine},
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
fn grouped_candidate_matching_and_sparse_branch_bm25_parity() -> Result<()> {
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

    let (_dir, store, engine) = temp_engine("sparse-doclen.img")?;
    let tid = TableId(31);
    let spec = SparseIndexSpec {
        name: "bm25_body".into(),
        attribute: "body".into(),
        metric: SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    };
    let mut schema = simple_schema(tid, "bm25_parity", "pk", false);
    schema.sparse_indexes.push(spec.clone());
    engine.create_table(&schema)?;
    let docs = [
        ("d0", "rust storage engine"),
        ("d1", "rust engine fast storage durable raft"),
        ("d2", "storage engine consensus"),
    ];
    let mut wand = BlockMaxWandIndex::new(Bm25Params::from_millis(1200, 750)?)?;
    for (i, (pk, body)) in docs.iter().enumerate() {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S((*pk).into())),
                ("body".into(), AttributeValue::S((*body).into())),
            ]),
        )?;
        let (tf, total) = tokenize_for_bm25(body);
        wand.upsert_bm25_doc((i + 1) as u64, &tf, total.max(1))?;
    }
    let snap = store.snapshot()?;
    let got = run_sparse_leg(
        &LegExecCtx {
            engine: &engine,
            snap: &snap,
            table_id: tid,
        },
        SparseLegInput {
            spec: &spec,
            text_query: Some("rust storage"),
            sparse_vector: None,
            top_k: 10,
        },
        &FilterStage::Unfiltered,
        &mut HybridSearchScratch::new(),
    )?;
    let exp = wand.search_bm25_with_table_and_scratch(
        &tokenize_unicode_cjk("rust storage"),
        &wand.doc_len_table(),
        10,
        |_| true,
        &mut WandSearchScratch::new(),
    )?;
    assert!(
        got.len() == exp.len()
            && got
                .iter()
                .zip(&exp)
                .all(|((bi, bs), (ei, es))| bi == ei && (bs - es).abs() < 1e-5)
    );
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
