#![forbid(unsafe_code)]

use std::sync::Arc;

use crate::payload::{
    DocBitset, DocIdAllocator, DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadFieldType,
    PayloadIndex, PayloadIndexLimits, PayloadPredicate, PayloadValue, plan_filter,
};

fn kw_eq(field: &str, v: &str) -> PayloadPredicate {
    PayloadPredicate::Eq {
        attribute: field.into(),
        value: PayloadValue::Keyword(v.into()),
    }
}
fn bool_eq(field: &str, value: bool) -> PayloadPredicate {
    PayloadPredicate::BoolEq {
        attribute: field.into(),
        value,
    }
}
fn range(field: &str, min: f64, min_inc: bool, max: f64, max_inc: bool) -> PayloadPredicate {
    PayloadPredicate::RangeBounds {
        attribute: field.into(),
        min: Some(min),
        min_inclusive: min_inc,
        max: Some(max),
        max_inclusive: max_inc,
    }
}
fn tags_all(field: &str, tags: &[&str]) -> PayloadPredicate {
    PayloadPredicate::TagContainsAll {
        attribute: field.into(),
        tags: tags.iter().map(|&s| s.into()).collect(),
    }
}
fn tags_any(field: &str, tags: &[&str]) -> PayloadPredicate {
    PayloadPredicate::TagContainsAny {
        attribute: field.into(),
        tags: tags.iter().map(|&s| s.into()).collect(),
    }
}

#[test]
fn payload_index_crud_predicates_and_optimizer_plans() {
    let mut idx = PayloadIndex::new();
    for (f, t) in [
        ("category", PayloadFieldType::Keyword),
        ("price", PayloadFieldType::Numeric),
        ("active", PayloadFieldType::Bool),
        ("tags", PayloadFieldType::TagSet),
    ] {
        idx.define_field(f, t).unwrap();
    }
    let upsert = |idx: &mut PayloadIndex, id, cat: &str, price, act, tags: &[&str]| {
        idx.upsert_doc(
            id,
            &[
                ("category", PayloadValue::Keyword(cat.into())),
                ("price", PayloadValue::Float(price)),
                ("active", PayloadValue::Bool(act)),
                (
                    "tags",
                    PayloadValue::TagSet(tags.iter().map(|&s| s.into()).collect()),
                ),
            ],
        )
        .unwrap();
    };
    upsert(&mut idx, 1, "books", 19.5, true, &["rust", "db"]);
    upsert(&mut idx, 2, "books", 45.0, false, &["rust", "ai"]);
    upsert(&mut idx, 3, "music", 15.0, true, &["jazz", "db"]);
    assert_eq!(idx.total_docs(), 3);
    upsert(&mut idx, 2, "books", 25.0, true, &["ai"]);

    let rp = range("price", 15.0, false, 30.0, true);
    assert_eq!(idx.estimate_cardinality(&rp).unwrap(), 2);
    assert_eq!(idx.evaluate(&rp).unwrap().to_sorted_vec(), vec![1, 2]);

    let combo = PayloadPredicate::And(vec![
        kw_eq("category", "books"),
        bool_eq("active", true),
        tags_any("tags", &["db", "jazz"]),
    ]);
    assert_eq!(
        (
            idx.estimate_cardinality(&combo).unwrap(),
            idx.evaluate(&combo).unwrap().to_sorted_vec()
        ),
        (1, vec![1])
    );
    let tall = tags_all("tags", &["rust", "db"]);
    assert_eq!(idx.evaluate(&tall).unwrap().to_sorted_vec(), vec![1]);

    let or_p = PayloadPredicate::Or(vec![
        PayloadPredicate::In {
            attribute: "category".into(),
            values: vec![PayloadValue::Keyword("music".into())],
        },
        tags_any("tags", &["ai"]),
    ]);
    assert_eq!(idx.evaluate(&or_p).unwrap().to_sorted_vec(), vec![2, 3]);

    assert!(idx.remove_doc(1) && !idx.remove_doc(1) && idx.total_docs() == 2);
    assert!(idx.evaluate(&tall).unwrap().to_sorted_vec().is_empty());
    assert!(
        idx.upsert_doc(9, &[("price", PayloadValue::Keyword("oops".into()))])
            .is_err()
    );

    // Cost-based optimizer switching: PreFilterExact vs PostFilterIvfBitmap.
    let mut opt = PayloadIndex::new();
    for id in 0..1_000u32 {
        let tier = if id < 20 {
            "rare"
        } else if id < 420 {
            "mid"
        } else {
            "common"
        };
        opt.upsert_doc(
            id,
            &[
                ("tier", PayloadValue::Keyword(tier.into())),
                ("score", PayloadValue::Float(id as f64)),
            ],
        )
        .unwrap();
    }
    let cfg = OptimizerConfig::default();
    let rare = plan_filter(&opt, &kw_eq("tier", "rare"), cfg).unwrap();
    assert_eq!(
        (
            rare.plan,
            rare.matched_count,
            rare.selectivity_bps,
            rare.to_sorted_ids().len()
        ),
        (FilterExecutionPlan::PreFilterExact, 20, 200, 20)
    );
    let mid = plan_filter(&opt, &kw_eq("tier", "mid"), cfg).unwrap();
    assert_eq!(
        (mid.plan, mid.matched_count, mid.selectivity_bps),
        (FilterExecutionPlan::PostFilterIvfBitmap, 400, 4_000)
    );
    assert!(matches!(mid.matches, DocIdSet::Bitset(_)));
    let bs = mid.into_bitset();
    assert!(!bs.contains(19) && bs.contains(20) && bs.contains(419) && !bs.contains(420));
    let small_r = plan_filter(&opt, &range("score", 0.0, true, 199.0, true), cfg).unwrap();
    assert_eq!(
        (small_r.plan, small_r.matched_count),
        (FilterExecutionPlan::PreFilterExact, 200)
    );
}

#[test]
fn doc_id_set_mixed_and_and_arc_interning() {
    let a = DocIdSet::from_sorted(vec![1, 3, 5, 100, 101]);
    let b = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&[2, 3, 100, 200]));
    assert_eq!(a.intersect(&b).to_sorted_vec(), vec![3, 100]);
    assert_eq!(a.union(&b).to_sorted_vec(), vec![1, 2, 3, 5, 100, 101, 200]);
    assert!(b.contains(100) && !b.contains(101));

    let dense: Vec<u32> = (0..1_000).step_by(2).collect();
    let sparse = [4u32, 100, 512, 998, 1_500];
    let disjoint = [1u32, 3, 5, 999];
    let sorted = DocIdSet::from_sorted(dense.clone());
    let bitset = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&dense));
    for got in [
        sorted.intersect_sorted_slice(&sparse),
        bitset.intersect_sorted_slice(&sparse),
        DocIdSet::from_sorted(sparse.to_vec()).intersect_sorted_slice(&dense),
    ] {
        assert_eq!(got.to_sorted_vec(), vec![4, 100, 512, 998]);
    }
    let mid: Vec<u32> = (100..600).step_by(3).collect();
    let exp_mid: Vec<u32> = mid.iter().copied().filter(|x| x % 2 == 0).collect();
    assert_eq!(sorted.intersect_sorted_slice(&mid).to_sorted_vec(), exp_mid);
    assert_eq!(bitset.intersect_sorted_slice(&mid).to_sorted_vec(), exp_mid);
    assert!(sorted.intersect_sorted_slice(&disjoint).is_empty());
    assert!(bitset.intersect_sorted_slice(&disjoint).is_empty());
    assert!(sorted.intersect_sorted_slice(&[]).is_empty());
    assert!(DocIdSet::empty().intersect_sorted_slice(&dense).is_empty());

    let mut idx = PayloadIndex::new();
    for id in 0..240u32 {
        let tenant = match id % 12 {
            0 => "acme",
            1 | 2 => "beta",
            _ => "gamma",
        };
        let mut tags = vec!["common".into()];
        for (d, t) in [(3, "fast"), (4, "verified"), (5, "prod")] {
            if id % d == 0 {
                tags.push(t.into());
            }
        }
        idx.upsert_doc(
            id,
            &[
                ("tenant", PayloadValue::Keyword(tenant.into())),
                ("active", PayloadValue::Bool(id % 2 == 0)),
                ("score", PayloadValue::Float(id as f64)),
                ("tags", PayloadValue::TagSet(tags)),
                (
                    "region",
                    PayloadValue::Keyword(if id % 2 == 0 { "us" } else { "eu" }.into()),
                ),
            ],
        )
        .unwrap();
    }
    for f in ["tenant", "active", "score", "tags", "region"] {
        let canon = idx.field_key_arc(f).unwrap();
        for d in [0, 1, 239] {
            assert!(Arc::ptr_eq(canon, idx.doc_field_key_arc(d, f).unwrap()));
        }
    }

    assert_eq!(
        idx.evaluate(&tags_all("tags", &["prod"]))
            .unwrap()
            .to_sorted_vec(),
        (0..240u32).filter(|d| d % 5 == 0).collect::<Vec<_>>()
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["common", "fast", "verified", "prod"]))
            .unwrap()
            .to_sorted_vec(),
        vec![0, 60, 120, 180]
    );
    assert!(
        idx.evaluate(&tags_all("tags", &["common", "nonexistent"]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(idx.evaluate(&tags_all("tags", &[])).unwrap().len(), 240);

    let mixed = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![
            range("score", 0.0, true, 150.0, true),
            PayloadPredicate::In {
                attribute: "tenant".into(),
                values: vec![
                    PayloadValue::Keyword("acme".into()),
                    PayloadValue::Keyword("beta".into()),
                ],
            },
        ]),
        range("score", 20.0, true, 200.0, false),
        tags_all("tags", &["common", "fast", "prod"]),
        bool_eq("active", true),
        kw_eq("tenant", "acme"),
    ]);
    assert_eq!(
        idx.evaluate(&mixed).unwrap().to_sorted_vec(),
        vec![60, 120, 180]
    );

    let empty = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![bool_eq("active", true), bool_eq("active", false)]),
        range("score", 0.0, true, 240.0, true),
        kw_eq("tenant", "no-such-tenant"),
    ]);
    assert!(idx.evaluate(&empty).unwrap().is_empty());
}

#[test]
fn doc_id_allocator_reuse_overflow_guard_and_compaction() {
    // 1. Bounded allocator reuses freed IDs and fails closed on exhaustion without wraparound.
    let mut alloc = DocIdAllocator::with_max_id(3);
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(alloc.alloc().unwrap());
    }
    assert_eq!(ids, vec![0, 1, 2, 3]);
    assert!(matches!(
        alloc.alloc(),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert!(alloc.free(99).is_err());
    alloc.free(1).unwrap();
    assert!(alloc.free(1).is_err());
    alloc.free(3).unwrap();
    assert_eq!(alloc.live_count(), 2);
    assert_eq!(alloc.free_count(), 2);
    assert_eq!(alloc.alloc().unwrap(), 3);
    assert_eq!(alloc.alloc().unwrap(), 1);
    assert!(matches!(
        alloc.alloc(),
        Err(crate::Error::ResourceExhausted(_))
    ));

    // 2. High-churn u64 upsert/delete reuses freed internal u32 IDs cleanly and compacts.
    let limits = PayloadIndexLimits {
        max_docs: 4,
        ..PayloadIndexLimits::default()
    };
    let mut idx = PayloadIndex::with_limits(limits).unwrap();
    for round in 0..20u64 {
        let ext = 10_000 + round;
        let slot = idx
            .upsert_doc_u64(
                ext,
                &[
                    ("k", PayloadValue::Keyword(format!("v{round}"))),
                    ("n", PayloadValue::Float(round as f64)),
                ],
            )
            .unwrap();
        assert!(slot < 4);
        assert_eq!(idx.resolve_external_id(slot), Some(ext));
        assert_eq!(idx.resolve_internal_id(ext), Some(slot));
        assert!(idx.remove_doc_u64(ext));
        assert_eq!(idx.total_docs(), 0);
        assert_eq!(idx.total_postings(), 0);
    }

    let s0 = idx
        .upsert_doc_u64(100, &[("k", PayloadValue::Keyword("keep-a".into()))])
        .unwrap();
    let s1 = idx
        .upsert_doc_u64(200, &[("k", PayloadValue::Keyword("drop".into()))])
        .unwrap();
    let s2 = idx
        .upsert_doc_u64(300, &[("k", PayloadValue::Keyword("keep-b".into()))])
        .unwrap();
    assert!(idx.remove_doc_u64(200));
    assert_ne!(s0, s1);
    assert_ne!(s1, s2);

    let remapped = idx.compact_doc_ids().unwrap();
    assert_eq!(remapped, vec![(100, 0), (300, 1)]);
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(
        idx.evaluate(&kw_eq("k", "keep-a")).unwrap().to_sorted_vec(),
        vec![0]
    );
    assert_eq!(
        idx.evaluate(&kw_eq("k", "keep-b")).unwrap().to_sorted_vec(),
        vec![1]
    );

    // 3. Sparse extreme doc_ids work in DocBitset without 512 MiB allocation.
    let mut bs = DocBitset::from_sorted_ids(&[2, u32::MAX - 1, u32::MAX]);
    assert!(bs.contains(2) && bs.contains(u32::MAX - 1) && bs.contains(u32::MAX));
    assert_eq!(bs.to_sorted_vec(), vec![2, u32::MAX - 1, u32::MAX]);
    assert!(bs.remove(u32::MAX));
    assert!(!bs.contains(u32::MAX));
    assert_eq!(
        bs.intersect(&DocBitset::from_sorted_ids(&[u32::MAX - 1, 5]))
            .to_sorted_vec(),
        vec![u32::MAX - 1]
    );
}

#[test]
fn payload_index_incremental_updates_and_bounds_are_atomic() {
    let limits = PayloadIndexLimits {
        max_docs: 3,
        max_fields: 3,
        max_terms_per_field: 2,
        max_tags_per_doc: 2,
        max_value_bytes: 16,
        max_total_postings: 5,
    };
    let mut idx = PayloadIndex::with_limits(limits).unwrap();
    idx.upsert_doc(
        1,
        &[
            ("cat", PayloadValue::Keyword("books".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into(), "b".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 3);

    // Incremental update changing only tag `b` -> `c` keeps `cat` and `a` accurate.
    idx.upsert_doc(
        1,
        &[
            ("cat", PayloadValue::Keyword("books".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into(), "c".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 3);
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "books"))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert!(idx.evaluate(&tags_all("tags", &["b"])).unwrap().is_empty());
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a", "c"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );

    // Violations fail closed atomically with zero partial state mutation.
    assert!(
        idx.upsert_doc(2, &[("cat", PayloadValue::Keyword("x".repeat(17)))])
            .is_err()
    );
    assert!(
        idx.upsert_doc(
            2,
            &[(
                "tags",
                PayloadValue::TagSet(vec!["x".into(), "y".into(), "z".into()])
            )]
        )
        .is_err()
    );
    // `max_terms_per_field = 2`: `tags` already has `a` and `c`; adding `d` must fail cleanly.
    assert!(matches!(
        idx.upsert_doc(
            2,
            &[
                ("cat", PayloadValue::Keyword("music".into())),
                ("tags", PayloadValue::TagSet(vec!["d".into()]))
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 1);
    assert_eq!(idx.total_postings(), 3);
    assert!(idx.evaluate(&kw_eq("cat", "music")).unwrap().is_empty());

    // `max_total_postings = 5`: adding 2 postings fits (`3 + 2 == 5`), 6th posting rejects.
    idx.upsert_doc(
        2,
        &[
            ("cat", PayloadValue::Keyword("music".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 5);
    assert!(matches!(
        idx.upsert_doc(3, &[("cat", PayloadValue::Keyword("books".into()))]),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(idx.total_postings(), 5);

    // Updating an existing document must account for shared terms: removing its
    // posting for `a` cannot retire the dictionary entry while doc 2 owns one.
    assert!(matches!(
        idx.upsert_doc(
            1,
            &[
                ("cat", PayloadValue::Keyword("music".into())),
                ("tags", PayloadValue::TagSet(vec!["d".into(), "c".into()])),
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    // Adding only an existing term would exceed the global posting limit, even
    // though the dictionary itself is still within bounds.
    assert!(matches!(
        idx.upsert_doc(
            2,
            &[
                ("tags", PayloadValue::TagSet(vec!["c".into(), "a".into()])),
                ("cat", PayloadValue::Keyword("music".into())),
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(idx.total_postings(), 5);
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "books"))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "music"))
            .unwrap()
            .to_sorted_vec(),
        vec![2]
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1, 2]
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["c"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert!(idx.evaluate(&tags_all("tags", &["d"])).unwrap().is_empty());

    // At both limits, each sole-owner term retirement permits exactly one new
    // term. Reorder the input fields and tags on each repeated update.
    let mut retired = "c";
    for added in ["d", "e", "c"] {
        idx.upsert_doc(
            1,
            &[
                ("tags", PayloadValue::TagSet(vec![added.into(), "a".into()])),
                ("cat", PayloadValue::Keyword("books".into())),
            ],
        )
        .unwrap();
        assert_eq!(idx.total_postings(), 5);
        assert!(
            idx.evaluate(&tags_all("tags", &[retired]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            idx.evaluate(&tags_all("tags", &[added, "a"]))
                .unwrap()
                .to_sorted_vec(),
            vec![1]
        );
        assert_eq!(
            idx.evaluate(&tags_all("tags", &["a"]))
                .unwrap()
                .to_sorted_vec(),
            vec![1, 2]
        );
        retired = added;
    }

    // Duplicate inputs collapse to a single posting; an already canonicalized
    // set is a no-op. Empty and omitted sets both remove all of the doc's tags.
    for (tags, expected_postings) in [
        (vec!["a".into(), "a".into()], 4),
        (vec!["a".into()], 4),
        (vec![], 3),
        (vec!["d".into(), "a".into()], 5),
    ] {
        idx.upsert_doc(
            1,
            &[
                ("cat", PayloadValue::Keyword("books".into())),
                ("tags", PayloadValue::TagSet(tags)),
            ],
        )
        .unwrap();
        assert_eq!(idx.total_postings(), expected_postings);
    }
    idx.upsert_doc(1, &[("cat", PayloadValue::Keyword("books".into()))])
        .unwrap();
    assert_eq!(idx.total_postings(), 3);
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a"]))
            .unwrap()
            .to_sorted_vec(),
        vec![2]
    );
    assert!(idx.evaluate(&tags_all("tags", &["d"])).unwrap().is_empty());
    assert!(idx.remove_doc(1));
    assert!(idx.remove_doc(2));
    assert_eq!(idx.total_docs(), 0);
    assert_eq!(idx.total_postings(), 0);
    // Both dictionary slots must be free following the removals.
    idx.upsert_doc(
        3,
        &[("tags", PayloadValue::TagSet(vec!["x".into(), "y".into()]))],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 2);
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["x", "y"]))
            .unwrap()
            .to_sorted_vec(),
        vec![3]
    );
}
