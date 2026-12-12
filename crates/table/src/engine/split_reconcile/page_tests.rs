use crate::{
    engine::split_codec::{
        append_split_snapshot_raw_row, append_split_snapshot_row, begin_split_snapshot,
    },
    keys,
    test_support::{
        K4TableCluster, assert_zero_residual_storage, get, make_item, simple_schema,
        slab_live_extent_count, tkey,
    },
};
use contracts::table::{AttributeValue, TableId, TableSchema};
use model::{Error, Result};

fn page(
    schema: &TableSchema,
    start: &str,
    end: &str,
    cursor: Option<&[u8]>,
    last: bool,
    rows: &[(&str, i64)],
) -> Result<Vec<u8>> {
    let start = tkey(start, None).encode_partition_key()?;
    let end = tkey(end, None).encode_partition_key()?;
    let (mut bytes, flag, count) = begin_split_snapshot(schema, 1, &start, Some(&end), cursor)?;
    for &(pk, sk) in rows {
        let mut item = make_item(pk, sk, 1, "test", "split", None, None);
        // The wire key loses trailing decimal zeros. Projection must preserve them.
        if sk == 2 {
            item.insert("sk".into(), AttributeValue::N("2.00".into()));
        }
        if pk == "c" {
            item.insert("blob".into(), AttributeValue::B(vec![3; 24 * 1024]));
        }
        append_split_snapshot_row(
            &mut bytes,
            &tkey(pk, Some(sk)),
            &item,
            schema.max_item_bytes(),
        )?;
    }
    bytes[flag] = u8::from(last);
    bytes[count..count + 4].copy_from_slice(&(rows.len() as u32).to_be_bytes());
    Ok(bytes)
}

#[test]
fn rejects_invalid_windows_before_approval_and_replays_after_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-window")?;
    let tid = TableId(1708);
    let mut schema = simple_schema(tid, "split-window", "pk", true);
    schema.incarnation = 1;
    let cursor = |pk, sk| keys::row_key(tid, &tkey(pk, Some(sk)));
    let mid = cursor("b", 2)?;
    let (mut mismatch, flag, count) = begin_split_snapshot(&schema, 1, &[], None, None)?;
    mismatch[flag] = 1;
    mismatch[count..count + 4].copy_from_slice(&65_u32.to_be_bytes());
    for sk in 0..65 {
        let item = make_item("b", sk.min(63), 1, "test", "split", None, None);
        append_split_snapshot_row(
            &mut mismatch,
            &tkey("b", Some(sk)),
            &item,
            schema.max_item_bytes(),
        )?;
    }
    let invalid = [
        mismatch,
        page(&schema, "b", "d", None, true, &[("a", 1)])?,
        page(&schema, "b", "d", None, true, &[("b", 1), ("d", 1)])?,
        page(&schema, "b", "d", None, true, &[("b", 2), ("b", 1)])?,
        page(&schema, "b", "d", None, false, &[("b", 1), ("b", 1)])?,
        page(&schema, "b", "d", Some(&mid), true, &[("b", 1)])?,
        page(&schema, "b", "d", Some(&mid), false, &[("b", 2)])?,
        page(&schema, "b", "d", Some(&cursor("a", 1)?), true, &[])?,
        page(&schema, "b", "d", Some(&cursor("d", 1)?), true, &[])?,
        page(&schema, "b", "d", Some(&mid[..mid.len() - 1]), true, &[])?,
        page(&schema, "d", "b", None, true, &[])?,
        page(&schema, "b", "b", None, true, &[])?,
        page(&schema, "b", "d", None, false, &[])?,
    ];
    let seed = page(
        &schema,
        "b",
        "d",
        None,
        true,
        &[("b", 1), ("b", 2), ("c", 1)],
    )?;
    let first = page(&schema, "b", "d", None, false, &[("b", 2)])?;
    let tail = page(&schema, "b", "d", Some(&mid), true, &[])?;
    assert!(cluster.shard_count() >= 4);
    for round in 0..2 {
        for s in 0..cluster.shard_count() {
            let primary = &cluster.primary_engines[s];
            let follower = &cluster.follower_engines[s];
            let generations = || -> Result<_> {
                Ok((
                    cluster.primary_stores[s].generation()?,
                    cluster.follower_stores[s].generation()?,
                ))
            };
            let before = generations()?;
            for bad in &invalid {
                // Even a fenced replica sees corruption first, before write approval.
                for engine in [primary, follower] {
                    assert!(matches!(
                        engine.import_range_snapshot_for_op(bad, 99),
                        Err(Error::Corruption(_))
                    ));
                }
                assert_eq!(generations()?, before);
            }
            if round == 0 {
                assert!(matches!(
                    primary.get_table_schema(tid),
                    Err(Error::NotFound)
                ));
                assert_eq!(primary.import_range_snapshot_for_op(&seed, 1)?, 3);
            }
            // A valid slab descriptor cannot authorize a row below the declared lower bound.
            let raw = cluster.primary_stores[s]
                .snapshot()?
                .get_with(&cursor("c", 1)?, |v| Ok(v.to_vec()))?
                .expect("seed row");
            assert!(!super::decode_slab_row_ptrs(&raw)?.is_empty());
            let start = tkey("d", None).encode_partition_key()?;
            let (mut pinned, flag, count) = begin_split_snapshot(&schema, 1, &start, None, None)?;
            pinned[flag] = 1;
            pinned[count..count + 4].copy_from_slice(&1_u32.to_be_bytes());
            append_split_snapshot_raw_row(&mut pinned, &tkey("c", Some(1)), &raw)?;
            let seeded = generations()?;
            assert!(matches!(
                primary.import_range_snapshot_for_op(&pinned, 99),
                Err(Error::Corruption(_))
            ));
            assert_eq!(generations()?, seeded);
            assert!(matches!(
                follower.import_range_snapshot_for_op(&first, 2),
                Err(Error::Conflict(_))
            ));
            for _ in 0..2 {
                assert_eq!(primary.import_range_snapshot_for_op(&first, 2)?, 1);
                for engine in [primary, follower] {
                    assert!(get(engine, tid, tkey("b", Some(1)), true)?.is_none());
                    let row = get(engine, tid, tkey("b", Some(2)), true)?.expect("live row");
                    assert_eq!(row.get("sk"), Some(&AttributeValue::N("2.00".into())));
                    assert!(get(engine, tid, tkey("c", Some(1)), true)?.is_some());
                }
            }
        }
        if round == 0 {
            assert!(slab_live_extent_count(&cluster.slab) > 0);
            // Reopen the persisted follower images as primaries and reverse replication.
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
    }
    for primary in &cluster.primary_engines {
        for _ in 0..2 {
            assert_eq!(primary.import_range_snapshot_for_op(&tail, 2)?, 0);
        }
    }
    cluster.restart();
    for engine in cluster
        .primary_engines
        .iter()
        .chain(&cluster.follower_engines)
    {
        assert!(get(engine, tid, tkey("b", Some(2)), true)?.is_some());
        assert!(get(engine, tid, tkey("c", Some(1)), true)?.is_none());
    }
    for primary in &cluster.primary_engines {
        primary.delete_table(tid)?;
    }
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
    }
    Ok(())
}
