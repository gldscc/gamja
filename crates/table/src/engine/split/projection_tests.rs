use super::*;
use crate::{
    engine::{KvDurabilityPort, store_io::scan_snapshot_prefix},
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, full_schema, hybrid_schema, make_hybrid_item, make_item, put,
        tkey,
    },
};
use contracts::{
    slab::SlabPort,
    table::{
        AttributeValue, GlobalSecondaryIndex, PlatformService, Projection, QuantizationKind,
        TableOwnership,
    },
};
use std::sync::atomic::{AtomicBool, Ordering};

fn schemas() -> Vec<TableSchema> {
    let id = TableId(1707);
    let mut all = full_schema(id, "projection", QuantizationKind::Float32, 4, 4);
    let hybrid = hybrid_schema(id, "projection");
    all.sparse_indexes = hybrid.sparse_indexes;
    all.payload_indexes = hybrid.payload_indexes;
    all.multi_vector_indexes = hybrid.multi_vector_indexes;
    let plain = crate::test_support::simple_schema(id, "projection", "pk", true);
    let mut platform = plain.clone();
    platform.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::S3,
    };
    platform.name = "_gamja.s3.test_projection".into();
    platform.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: contracts::table::KeySchema {
            partition_key: all.lsis[1].sort_key.clone(),
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    vec![
        plain.clone(),
        TableSchema {
            lsis: all.lsis.clone(),
            ..plain.clone()
        },
        TableSchema {
            ttl: all.ttl.clone(),
            ..plain.clone()
        },
        TableSchema {
            vector_indexes: all.vector_indexes.clone(),
            ..plain.clone()
        },
        TableSchema {
            sparse_indexes: all.sparse_indexes.clone(),
            ..plain.clone()
        },
        TableSchema {
            payload_indexes: all.payload_indexes.clone(),
            ..plain.clone()
        },
        TableSchema {
            multi_vector_indexes: all.multi_vector_indexes.clone(),
            ..plain
        },
        platform,
        all,
    ]
}

#[test]
fn disabled_ttl_and_async_gsi_need_no_projection() {
    let cases = schemas();
    let mut schema = cases[0].clone();
    schema.ttl = cases[2].ttl.clone();
    schema.ttl.as_mut().unwrap().enabled = false;
    schema.gsis = cases[7].gsis.clone();
    assert!(SecondaryProjections::for_schema(&schema).is_empty());
}

struct Approval {
    bridge: Arc<ReplicatedTableKvBridge>,
    gated: AtomicBool,
    committed: AtomicBool,
    acknowledged: AtomicBool,
}

impl KvDurabilityPort for Approval {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.bridge.before_write(scope)?;
        self.gated.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        assert!(self.gated.load(Ordering::SeqCst));
        let applied = self.bridge.commit_kv_ops(scope, ops)?;
        self.committed.store(applied, Ordering::SeqCst);
        Ok(applied)
    }
    fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
        assert!(self.committed.load(Ordering::SeqCst));
        self.acknowledged.store(true, Ordering::SeqCst);
        self.bridge.after_commit(scope, generation)
    }
}

fn projections(store: &volume::Store, id: TableId) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut entries = Vec::new();
    let meta = keys::meta_prefix(id)?;
    let rows = keys::row_prefix(id)?;
    scan_snapshot_prefix(
        &store.snapshot()?,
        &keys::table_prefix(id)?,
        None,
        true,
        |k, v| {
            if !k.starts_with(&meta) && !k.starts_with(&rows) {
                entries.push((k.to_vec(), v.to_vec()));
            }
            Ok(true)
        },
    )?;
    Ok(entries)
}

const INLINE_SHARD: usize = 2;

fn import_pages(cluster: &K4TableCluster, inline: &[u8], pinned: &[u8]) -> Result<()> {
    for shard in 1..cluster.shard_count() {
        let page = if shard == INLINE_SHARD {
            inline
        } else {
            pinned
        };
        assert!(matches!(
            cluster.follower_engines[shard].import_range_snapshot(page),
            Err(Error::Conflict(_))
        ));
        let approval = Arc::new(Approval {
            bridge: ReplicatedTableKvBridge::primary(
                cluster.primary_stores[shard].clone(),
                cluster.follower_stores[shard].clone(),
            ),
            gated: false.into(),
            committed: false.into(),
            acknowledged: false.into(),
        });
        let engine = TableEngine::with_bridge(
            cluster.primary_stores[shard].clone(),
            approval.clone(),
            cluster.slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        assert_eq!(engine.import_range_snapshot(page)?, 1);
        assert!(approval.acknowledged.load(Ordering::SeqCst));
    }
    Ok(())
}

#[test]
fn pinned_and_inline_projection_parity_across_restart_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("projection")?;
    let key = tkey("row", Some(1));
    let mut item = make_hybrid_item(
        "row",
        1,
        [1., 0., 0., 0.],
        "body text",
        vec![(3, 1.)],
        "cat",
        1,
        true,
        &["tag"],
    );
    item.extend(make_item(
        "row",
        1,
        42,
        "tag",
        "title",
        Some(9_999_999_999),
        None,
    ));
    item.insert("blob".into(), AttributeValue::B(vec![42; 24 * 1024]));
    for (case, mut schema) in schemas().into_iter().enumerate() {
        let id = TableId(schema.id.0 + case as u64);
        schema.id = id;
        assert_eq!(
            SecondaryProjections::for_schema(&schema).is_empty(),
            case == 0
        );
        let source = &cluster.primary_engines[0];
        source.create_table(&schema)?;
        put(source, id, item.clone())?;
        let pinned = source.export_range_snapshot(id, &[], None)?;
        let parsed = decode_split_snapshot(SplitSnapshotHeader::read(&pinned)?)?;
        let [SplitSnapshotRow::PinnedSlabRaw { raw, .. }] = parsed.rows.as_slice() else {
            panic!("expected pinned snapshot")
        };
        let (mut inline, last, count) =
            begin_split_snapshot(&parsed.schema, parsed.epoch, &[], None, None)?;
        inline[last] = 1;
        inline[count..count + 4].copy_from_slice(&1u32.to_be_bytes());
        append_split_snapshot_row(&mut inline, &key, &item)?;
        for target in cluster.primary_engines.iter().skip(1) {
            target.create_table(&parsed.schema)?;
        }
        import_pages(&cluster, &inline, &pinned)?;
        let expected = projections(&cluster.primary_stores[INLINE_SHARD], id)?;
        assert_eq!(expected.is_empty(), case == 0, "case {case}");
        for pass in 0..3 {
            if pass == 1 {
                let keys = vec![vec![key.clone()]; cluster.shard_count()];
                assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
            } else if pass == 2 {
                // Replaying the page after recovery must replace the old pins and projections.
                import_pages(&cluster, &inline, &pinned)?;
            }
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                // The ordinary put on shard 0 may emit CDC. Both import modes suppress it.
                for (shard, store) in stores.iter().enumerate().skip(1) {
                    assert_eq!(
                        projections(store, id)?,
                        expected,
                        "case {case} shard {shard}"
                    );
                    if shard != INLINE_SHARD {
                        assert_eq!(
                            store.snapshot()?.get(&keys::row_key(id, &key)?)?.as_deref(),
                            Some(raw.as_slice())
                        );
                    }
                }
            }
        }
        for engine in &cluster.primary_engines {
            engine.delete_table(id)?;
        }
        cluster.slab.seal_active_slab()?;
        cluster.slab.compact()?;
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[id], &cluster.slab)?;
        }
    }
    Ok(())
}
