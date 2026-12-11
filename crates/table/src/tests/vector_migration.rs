use super::{full_schema, put_v, vec_req};
use crate::{
    engine::{KvDurabilityPort, TableEngine, store_io::load_centroid_directory},
    keys,
    test_support::{
        DEFAULT_TEST_SHARD_COUNT, K4TableCluster, ReplicatedTableKvBridge,
        assert_zero_residual_storage,
    },
    workers::SpfreshMaintainer,
};
use contracts::{
    slab::SlabPort,
    table::{QuantizationKind, TableId, VectorSearchPort},
};
use model::{
    Error, Result,
    binary::{seal_blake3_frame, verify_blake3_frame},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vector::spfresh::{CentroidDirectory, DIRECTORY_MAGIC, NlistTarget};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

struct InterruptStamp {
    inner: Arc<ReplicatedTableKvBridge>,
    commits: AtomicUsize,
}

impl KvDurabilityPort for InterruptStamp {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.inner.before_write(scope)
    }

    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        if self.commits.fetch_add(1, Ordering::Relaxed) == 1 {
            return Err(Error::Backend("interrupted before the format stamp".into()));
        }
        self.inner.commit_kv_ops(scope, ops)
    }
}

fn legacy_directory(dir: &CentroidDirectory) -> Result<Vec<u8>> {
    let v2 = dir.encode()?;
    let body = verify_blake3_frame(&v2, &DIRECTORY_MAGIC, 0)?;
    // v1 has a reserved byte after the raw encoding and no configured target.
    let mut legacy = Vec::from(1u32.to_le_bytes());
    legacy.extend_from_slice(&body[4..23]);
    legacy.push(0);
    legacy.extend_from_slice(&body[26..]);
    Ok(seal_blake3_frame(&DIRECTORY_MAGIC, &legacy))
}

#[test]
fn directory_upgrade_resumes_after_restart_and_follower_takeover() -> Result<()> {
    let mut cluster = K4TableCluster::new("vector-migration")?;
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    let tid = TableId(396);
    let index_id = keys::deterministic_index_id("vec-idx");
    let dir_key = keys::spfresh_dir_key(tid, index_id)?;
    let stamp_key = keys::spfresh_dir_format_key(tid, index_id)?;
    let query = vec_req(tid, "vec-idx", vec![1.0, 0.0], 1);
    let mut expected = Vec::new();
    for shard in 0..cluster.shard_count() {
        let engine = &cluster.primary_engines[shard];
        engine.create_table(&full_schema(
            tid,
            "legacy-vectors",
            QuantizationKind::Float32,
            2,
            7,
        ))?;
        put_v(engine, tid, "pk", 1, vec![1.0, 0.0])?;
        SpfreshMaintainer::new(engine).maintain_once(tid, "vec-idx")?;
        let directory = load_centroid_directory(
            &engine.store().snapshot()?,
            cluster.slab.as_ref(),
            tid,
            index_id,
        )?
        .unwrap();
        assert_eq!(directory.entries.len(), 1);
        let hit = engine.vector_query(&query)?.hits.remove(0);
        expected.push((directory.encode()?, hit.key, hit.score.to_bits()));
        let legacy = legacy_directory(&directory)?;
        if shard == 0 {
            let mut unconfigured = directory;
            unconfigured.config.nlist_target = NlistTarget::Unconfigured;
            engine.store().commit_kv_ops(
                &[KvOp::Put(&dir_key, &unconfigured.encode()?)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
            assert!(matches!(
                load_centroid_directory(
                    &engine.store().snapshot()?,
                    cluster.slab.as_ref(),
                    tid,
                    index_id
                ),
                Err(Error::Corruption(_))
            ));
        }
        for store in [
            &cluster.primary_stores[shard],
            &cluster.follower_stores[shard],
        ] {
            store.commit_kv_ops(
                &[KvOp::Put(&dir_key, &legacy), KvOp::Delete(&stamp_key)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
        }
    }

    cluster.restart();
    for (shard, (encoded, _, _)) in expected.iter().enumerate() {
        let primary = Arc::clone(&cluster.primary_stores[shard]);
        let follower = Arc::clone(&cluster.follower_stores[shard]);
        let slab: Arc<dyn SlabPort> = cluster.slab.clone();
        let fenced = &cluster.follower_engines[shard];
        assert!(matches!(
            fenced.activate_vector_directory_format(),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            fenced.vector_query(&query),
            Err(Error::Corruption(_))
        ));

        // Leave the rewritten directory replicated with the old (absent) stamp.
        let bridge = Arc::new(InterruptStamp {
            inner: ReplicatedTableKvBridge::primary(Arc::clone(&primary), Arc::clone(&follower)),
            commits: AtomicUsize::new(0),
        });
        let interrupted = TableEngine::with_bridge(primary, bridge, slab);
        assert!(matches!(
            interrupted.activate_vector_directory_format(),
            Err(Error::Backend(_))
        ));
        let snap = follower.snapshot()?;
        assert_eq!(snap.get(&dir_key)?.as_deref(), Some(encoded.as_slice()));
        assert!(snap.get(&stamp_key)?.is_none());
        assert!(matches!(
            fenced.vector_query(&query),
            Err(Error::Corruption(_))
        ));
    }

    cluster.restart();
    for (shard, (encoded, key, distance)) in expected.into_iter().enumerate() {
        let (owner, replica): (&Arc<Store>, &Arc<Store>) = if shard % 2 == 0 {
            (
                &cluster.primary_stores[shard],
                &cluster.follower_stores[shard],
            )
        } else {
            (
                &cluster.follower_stores[shard],
                &cluster.primary_stores[shard],
            )
        };
        let slab: Arc<dyn SlabPort> = cluster.slab.clone();
        let bridge = ReplicatedTableKvBridge::primary(Arc::clone(owner), Arc::clone(replica));
        let engine = TableEngine::with_bridge(Arc::clone(owner), bridge, slab);
        engine.activate_vector_directory_format()?;
        engine.activate_vector_directory_format()?;
        for store in [owner, replica] {
            let dir =
                load_centroid_directory(&store.snapshot()?, cluster.slab.as_ref(), tid, index_id)?
                    .unwrap();
            assert_eq!(dir.config.nlist_target, NlistTarget::Configured(7));
            assert_eq!(dir.encode()?, encoded);
        }
        let hit = engine.vector_query(&query)?.hits.remove(0);
        assert_eq!((hit.key, hit.score.to_bits()), (key, distance));
        assert_eq!(
            SpfreshMaintainer::new(&engine)
                .maintain_once(tid, "vec-idx")?
                .compacted_vectors,
            1
        );
        engine.delete_table(tid)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
    Ok(())
}
