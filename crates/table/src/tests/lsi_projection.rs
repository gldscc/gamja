use super::lsi_q;
use crate::engine::projection::resolve_lsi_item_from_snap;
use crate::{
    engine::{
        TableEngine,
        codec::{SLAB_SPILL_THRESHOLD_BYTES, decode_lsi_value, encode_lsi_value},
    },
    test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
        branch_ctx, create_branch_meta, put, simple_schema, tkey,
    },
};
use contracts::{
    slab::SlabPort,
    table::{
        AttributeType, AttributeValue, FilterExpr, Item, KeyAttribute, LocalSecondaryIndex,
        Projection, TableId,
    },
};
use model::Result;

fn projected(sk: i64, bytes: usize) -> Item {
    Item::from([
        ("pk".into(), AttributeValue::S("orders".into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("rank".into(), AttributeValue::N(sk.to_string())),
        ("payload".into(), AttributeValue::B(vec![7; bytes])),
    ])
}

fn check_queries(engine: &TableEngine, tid: TableId, expected: &[Item]) -> Result<()> {
    let branch = branch_ctx("review", None);
    for ctx in [None, Some(&branch)] {
        let mut req = lsi_q(tid, Some("by-rank"), "orders", 10);
        let rows = engine.query_branch(&req, ctx)?.items;
        assert_eq!(rows.len(), expected.len());
        for (row, wanted) in rows.iter().zip(expected) {
            assert_eq!(
                row.keys().collect::<Vec<_>>(),
                wanted.keys().collect::<Vec<_>>()
            );
            assert_eq!(row, wanted);
        }
        for (expression, count) in [
            ("attribute_exists(marker)", 0),
            (
                "attribute_exists(payload) AND attribute_not_exists(marker)",
                expected.len(),
            ),
        ] {
            req.filter = Some(FilterExpr {
                expression: expression.into(),
                expr_attr_names: Default::default(),
                expr_attr_values: Default::default(),
            });
            assert_eq!(engine.query_branch(&req, ctx)?.items.len(), count);
        }
    }
    Ok(())
}

#[test]
fn include_is_size_independent_on_main_and_branch_after_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("lsi-include")?;
    let tid = TableId(1680);
    let mut schema = simple_schema(tid, "orders", "pk", true);
    schema.lsis.push(LocalSecondaryIndex {
        name: "by-rank".into(),
        sort_key: KeyAttribute {
            name: "rank".into(),
            kind: AttributeType::Number,
        },
        projection: Projection::Include(vec!["payload".into()]),
    });
    // The inline tag is outside the encoded item size limit.
    let overhead = encode_lsi_value(&projected(1, 0))?.len() - 1;
    let boundary = SLAB_SPILL_THRESHOLD_BYTES - overhead;
    let expected = [
        projected(1, 8),
        projected(2, boundary),
        projected(3, boundary + 1),
        projected(4, 5 * 1024),
    ];
    let mut keys = Vec::new();
    for (i, item) in expected.iter().enumerate() {
        assert_eq!(decode_lsi_value(&encode_lsi_value(item)?)?.is_some(), i < 2);
        keys.push(tkey("orders", Some(i as i64 + 1)));
    }
    let mut surviving = Vec::new();
    for shard in 0..cluster.shard_count() {
        let primary = &cluster.primary_engines[shard];
        primary.create_table(&schema)?;
        for (i, item) in expected.iter().enumerate() {
            let mut full = item.clone();
            full.insert("marker".into(), AttributeValue::Bool(true));
            put(primary, tid, full.clone())?;
            // Every approved write must already be visible on the fenced follower.
            assert_eq!(
                crate::test_support::get(
                    &cluster.follower_engines[shard],
                    tid,
                    keys[i].clone(),
                    true
                )?,
                Some(full)
            );
        }
        let snap = cluster.primary_stores[shard].snapshot()?;
        let resolve = |key: &_, raw: &[u8]| {
            resolve_lsi_item_from_snap(
                &snap,
                cluster.slab.as_ref(),
                &schema,
                &schema.lsis[0],
                key,
                raw,
            )
        };
        let mut pointer = encode_lsi_value(&expected[3])?;
        assert_eq!(resolve(&tkey("missing", Some(1)), &pointer)?, None);
        pointer.push(0);
        assert!(
            resolve(&keys[3], &pointer).is_err(),
            "malformed pointer must fail closed"
        );
        surviving.push(keys.clone());
        for store in [
            &cluster.primary_stores[shard],
            &cluster.follower_stores[shard],
        ] {
            create_branch_meta(store, "review", None, &schema.name, None, 1000);
        }
        check_queries(primary, tid, &expected)?;
    }
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &surviving)?;
    for follower in &cluster.follower_engines {
        check_queries(follower, tid, &expected)?;
    }
    for primary in &cluster.primary_engines {
        primary.delete_table(tid)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
    }
    Ok(())
}
