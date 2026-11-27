#![forbid(unsafe_code)]

use crate::payload::{
    DocBitset, DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadFieldType, PayloadIndex,
    PayloadPredicate, PayloadQueryValue, PayloadValue, plan_filter,
};

#[test]
fn payload_index_supports_keyword_numeric_bool_tagset_and_updates() {
    let mut idx = PayloadIndex::new();
    idx.define_field("category", PayloadFieldType::Keyword)
        .unwrap();
    idx.define_field("price", PayloadFieldType::Numeric)
        .unwrap();
    idx.define_field("active", PayloadFieldType::Bool).unwrap();
    idx.define_field("tags", PayloadFieldType::TagSet).unwrap();

    idx.upsert_doc(
        1,
        &[
            ("category", PayloadValue::Keyword("books".into())),
            ("price", PayloadValue::Numeric(19.5)),
            ("active", PayloadValue::Bool(true)),
            (
                "tags",
                PayloadValue::TagSet(vec!["rust".into(), "db".into()]),
            ),
        ],
    )
    .unwrap();
    idx.upsert_doc(
        2,
        &[
            ("category", PayloadValue::Keyword("books".into())),
            ("price", PayloadValue::Numeric(45.0)),
            ("active", PayloadValue::Bool(false)),
            (
                "tags",
                PayloadValue::TagSet(vec!["rust".into(), "ai".into()]),
            ),
        ],
    )
    .unwrap();
    idx.upsert_doc(
        3,
        &[
            ("category", PayloadValue::Keyword("music".into())),
            ("price", PayloadValue::Numeric(15.0)),
            ("active", PayloadValue::Bool(true)),
            (
                "tags",
                PayloadValue::TagSet(vec!["jazz".into(), "db".into()]),
            ),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_docs(), 3);

    // Update doc 2 price and active flag; verify stale posting removed.
    idx.upsert_doc(
        2,
        &[
            ("category", PayloadValue::Keyword("books".into())),
            ("price", PayloadValue::Numeric(25.0)),
            ("active", PayloadValue::Bool(true)),
            ("tags", PayloadValue::TagSet(vec!["ai".into()])),
        ],
    )
    .unwrap();

    let range_pred = PayloadPredicate::Range {
        field: "price".into(),
        min: Some(15.0),
        min_inclusive: false,
        max: Some(30.0),
        max_inclusive: true,
    };
    assert_eq!(idx.estimate_cardinality(&range_pred).unwrap(), 2);
    assert_eq!(
        idx.evaluate(&range_pred).unwrap().to_sorted_vec(),
        vec![1, 2]
    );

    let combo = PayloadPredicate::And(vec![
        PayloadPredicate::Eq {
            field: "category".into(),
            value: PayloadQueryValue::Keyword("books".into()),
        },
        PayloadPredicate::BoolEq {
            field: "active".into(),
            value: true,
        },
        PayloadPredicate::TagContainsAny {
            field: "tags".into(),
            tags: vec!["db".into(), "jazz".into()],
        },
    ]);
    assert_eq!(idx.estimate_cardinality(&combo).unwrap(), 1);
    assert_eq!(idx.evaluate(&combo).unwrap().to_sorted_vec(), vec![1]);

    let tag_all = PayloadPredicate::TagContainsAll {
        field: "tags".into(),
        tags: vec!["rust".into(), "db".into()],
    };
    assert_eq!(idx.evaluate(&tag_all).unwrap().to_sorted_vec(), vec![1]);

    let or_pred = PayloadPredicate::Or(vec![
        PayloadPredicate::In {
            field: "category".into(),
            values: vec![PayloadQueryValue::Keyword("music".into())],
        },
        PayloadPredicate::TagContainsAny {
            field: "tags".into(),
            tags: vec!["ai".into()],
        },
    ]);
    assert_eq!(idx.evaluate(&or_pred).unwrap().to_sorted_vec(), vec![2, 3]);

    assert!(idx.remove_doc(1));
    assert!(!idx.remove_doc(1));
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(
        idx.evaluate(&tag_all).unwrap().to_sorted_vec(),
        Vec::<u32>::new()
    );

    // Type mismatch rejected fail-closed.
    assert!(
        idx.upsert_doc(9, &[("price", PayloadValue::Keyword("oops".into()))])
            .is_err()
    );
}

#[test]
fn cost_based_optimizer_switches_between_prefilter_and_postfilter() {
    let mut idx = PayloadIndex::new();
    for doc_id in 0..1_000u32 {
        let tier = if doc_id < 20 {
            "rare"
        } else if doc_id < 420 {
            "mid"
        } else {
            "common"
        };
        idx.upsert_doc(
            doc_id,
            &[
                ("tier", PayloadValue::Keyword(tier.into())),
                ("score", PayloadValue::Numeric(doc_id as f64)),
            ],
        )
        .unwrap();
    }

    let cfg = OptimizerConfig::default();

    // 20 / 1000 = 2% (< 5%) and <= 256 -> PreFilterExact
    let rare_plan = plan_filter(
        &idx,
        &PayloadPredicate::Eq {
            field: "tier".into(),
            value: PayloadQueryValue::Keyword("rare".into()),
        },
        cfg,
    )
    .unwrap();
    assert_eq!(rare_plan.plan, FilterExecutionPlan::PreFilterExact);
    assert_eq!(rare_plan.matched_count, 20);
    assert_eq!(rare_plan.selectivity_bps, 200);
    assert_eq!(rare_plan.to_sorted_ids().len(), 20);

    // 400 / 1000 = 40% (>= 5% and > 256) -> PostFilterIvfBitmap
    let mid_plan = plan_filter(
        &idx,
        &PayloadPredicate::Eq {
            field: "tier".into(),
            value: PayloadQueryValue::Keyword("mid".into()),
        },
        cfg,
    )
    .unwrap();
    assert_eq!(mid_plan.plan, FilterExecutionPlan::PostFilterIvfBitmap);
    assert_eq!(mid_plan.matched_count, 400);
    assert_eq!(mid_plan.selectivity_bps, 4_000);
    assert!(matches!(mid_plan.matches, DocIdSet::Bitset(_)));
    let bitset = mid_plan.into_bitset();
    assert!(!bitset.contains(19));
    assert!(bitset.contains(20));
    assert!(bitset.contains(419));
    assert!(!bitset.contains(420));

    // > 5% selectivity but <= 256 docs -> PreFilterExact
    let small_range = plan_filter(
        &idx,
        &PayloadPredicate::Range {
            field: "score".into(),
            min: Some(0.0),
            min_inclusive: true,
            max: Some(199.0),
            max_inclusive: true,
        },
        cfg,
    )
    .unwrap();
    assert_eq!(small_range.plan, FilterExecutionPlan::PreFilterExact);
    assert_eq!(small_range.matched_count, 200);
}

#[test]
fn doc_bitset_and_doc_id_set_operations_match() {
    let a = DocIdSet::from_sorted(vec![1, 3, 5, 100, 101]);
    let b = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&[2, 3, 100, 200]));
    assert_eq!(a.intersect(&b).to_sorted_vec(), vec![3, 100]);
    assert_eq!(a.union(&b).to_sorted_vec(), vec![1, 2, 3, 5, 100, 101, 200]);
    assert!(b.contains(100));
    assert!(!b.contains(101));
}
