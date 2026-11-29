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

#[test]
fn doc_id_set_intersect_sorted_slice_matches_intersect() {
    let dense: Vec<u32> = (0..1_000).step_by(2).collect();
    let sparse = [4u32, 100, 512, 998, 1_500];
    let disjoint = [1u32, 3, 5, 999];

    let sorted_set = DocIdSet::from_sorted(dense.clone());
    let bitset_set = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&dense));

    // Galloping path (small.len() * 16 < large.len())
    assert_eq!(
        sorted_set.intersect_sorted_slice(&sparse).to_sorted_vec(),
        vec![4, 100, 512, 998]
    );
    assert_eq!(
        bitset_set.intersect_sorted_slice(&sparse).to_sorted_vec(),
        vec![4, 100, 512, 998]
    );
    assert_eq!(
        DocIdSet::from_sorted(sparse.to_vec())
            .intersect_sorted_slice(&dense)
            .to_sorted_vec(),
        vec![4, 100, 512, 998]
    );

    // Two-pointer path & disjoint/empty slices
    let mid: Vec<u32> = (100..600).step_by(3).collect();
    let expected_mid: Vec<u32> = mid.iter().copied().filter(|x| x % 2 == 0).collect();
    assert_eq!(
        sorted_set.intersect_sorted_slice(&mid).to_sorted_vec(),
        expected_mid
    );
    assert_eq!(
        bitset_set.intersect_sorted_slice(&mid).to_sorted_vec(),
        expected_mid
    );
    assert!(sorted_set.intersect_sorted_slice(&disjoint).is_empty());
    assert!(bitset_set.intersect_sorted_slice(&disjoint).is_empty());
    assert!(sorted_set.intersect_sorted_slice(&[]).is_empty());
    assert!(DocIdSet::empty().intersect_sorted_slice(&dense).is_empty());
}

#[test]
fn eval_tags_all_mixed_eval_and_and_arc_interning() {
    use std::sync::Arc;

    let mut idx = PayloadIndex::new();
    idx.define_field("tenant", PayloadFieldType::Keyword)
        .unwrap();
    idx.define_field("active", PayloadFieldType::Bool).unwrap();
    idx.define_field("score", PayloadFieldType::Numeric)
        .unwrap();
    idx.define_field("tags", PayloadFieldType::TagSet).unwrap();

    for doc_id in 0..240u32 {
        let tenant = match doc_id % 12 {
            0 => "acme",
            1 | 2 => "beta",
            _ => "gamma",
        };
        let active = doc_id % 2 == 0;
        let mut tags = vec!["common".to_string()];
        if doc_id % 3 == 0 {
            tags.push("fast".to_string());
        }
        if doc_id % 4 == 0 {
            tags.push("verified".to_string());
        }
        if doc_id % 5 == 0 {
            tags.push("prod".to_string());
        }
        idx.upsert_doc(
            doc_id,
            &[
                ("tenant", PayloadValue::Keyword(tenant.into())),
                ("active", PayloadValue::Bool(active)),
                ("score", PayloadValue::Numeric(doc_id as f64)),
                ("tags", PayloadValue::TagSet(tags)),
                // Implicitly defined field (not pre-registered via define_field).
                (
                    "region",
                    PayloadValue::Keyword(if doc_id % 2 == 0 { "us" } else { "eu" }.into()),
                ),
            ],
        )
        .unwrap();
    }

    // Verify Arc<str> field name interning shares exact Arc pointers across documents and fields map.
    for field in ["tenant", "active", "score", "tags", "region"] {
        let canonical = idx.field_key_arc(field).unwrap();
        let d0 = idx.doc_field_key_arc(0, field).unwrap();
        let d1 = idx.doc_field_key_arc(1, field).unwrap();
        let d239 = idx.doc_field_key_arc(239, field).unwrap();
        assert!(Arc::ptr_eq(canonical, d0));
        assert!(Arc::ptr_eq(canonical, d1));
        assert!(Arc::ptr_eq(canonical, d239));
    }

    // TagContainsAll across 1, 3, missing, and empty tag lists.
    let single_tag = PayloadPredicate::TagContainsAll {
        field: "tags".into(),
        tags: vec!["prod".into()],
    };
    assert_eq!(
        idx.evaluate(&single_tag).unwrap().to_sorted_vec(),
        (0..240u32).filter(|d| d % 5 == 0).collect::<Vec<_>>()
    );

    let three_tags = PayloadPredicate::TagContainsAll {
        field: "tags".into(),
        tags: vec![
            "common".into(),
            "fast".into(),
            "verified".into(),
            "prod".into(),
        ],
    };
    assert_eq!(
        idx.evaluate(&three_tags).unwrap().to_sorted_vec(),
        vec![0, 60, 120, 180]
    );

    let missing_tag = PayloadPredicate::TagContainsAll {
        field: "tags".into(),
        tags: vec!["common".into(), "nonexistent".into()],
    };
    assert!(idx.evaluate(&missing_tag).unwrap().is_empty());

    let empty_tags = PayloadPredicate::TagContainsAll {
        field: "tags".into(),
        tags: vec![],
    };
    assert_eq!(idx.evaluate(&empty_tags).unwrap().len(), 240);

    // Mixed And with expensive Or/Range first and selective Eq/BoolEq/TagContainsAll after.
    let mixed_and = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![
            PayloadPredicate::Range {
                field: "score".into(),
                min: Some(0.0),
                min_inclusive: true,
                max: Some(150.0),
                max_inclusive: true,
            },
            PayloadPredicate::In {
                field: "tenant".into(),
                values: vec![
                    PayloadQueryValue::Keyword("acme".into()),
                    PayloadQueryValue::Keyword("beta".into()),
                ],
            },
        ]),
        PayloadPredicate::Range {
            field: "score".into(),
            min: Some(20.0),
            min_inclusive: true,
            max: Some(200.0),
            max_inclusive: false,
        },
        PayloadPredicate::TagContainsAll {
            field: "tags".into(),
            tags: vec!["common".into(), "fast".into(), "prod".into()],
        },
        PayloadPredicate::BoolEq {
            field: "active".into(),
            value: true,
        },
        PayloadPredicate::Eq {
            field: "tenant".into(),
            value: PayloadQueryValue::Keyword("acme".into()),
        },
    ]);
    // tenant == "acme" => d % 12 == 0; active => even; tags(fast & prod) => d % 15 == 0 => lcm(12,15)=60;
    // score in [20, 200) => {60, 120, 180}; Or matches (<=150 or tenant in {acme,beta}) => all three!
    assert_eq!(
        idx.evaluate(&mixed_and).unwrap().to_sorted_vec(),
        vec![60, 120, 180]
    );

    // Early empty-set short-circuit in eval_and when selective Eq matches nothing.
    let empty_and = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![
            PayloadPredicate::BoolEq {
                field: "active".into(),
                value: true,
            },
            PayloadPredicate::BoolEq {
                field: "active".into(),
                value: false,
            },
        ]),
        PayloadPredicate::Range {
            field: "score".into(),
            min: Some(0.0),
            min_inclusive: true,
            max: Some(240.0),
            max_inclusive: true,
        },
        PayloadPredicate::Eq {
            field: "tenant".into(),
            value: PayloadQueryValue::Keyword("no-such-tenant".into()),
        },
    ]);
    assert!(idx.evaluate(&empty_and).unwrap().is_empty());
}
