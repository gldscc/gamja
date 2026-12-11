use super::{full_schema, put_v, vec_req};
use crate::{
    engine::{
        KvDurabilityPort, TableEngine,
        codec::{ROW_TAG_SLAB, decode_raw_or_slab, decode_slab_row_ptrs},
        store_io::load_centroid_directory,
    },
    keys,
    test_support::{
        DEFAULT_TEST_SHARD_COUNT, K4TableCluster, ReplicatedTableKvBridge,
        assert_zero_residual_storage, slab_live_extent_count,
    },
    workers::SpfreshMaintainer,
};
use contracts::{
    slab::{ContentId, SlabPort},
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
use vector::spfresh::{
    CentroidDirectory, DIRECTORY_MAGIC, NlistTarget, codec::DIRECTORY_FORMAT_STAMP,
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

#[derive(Clone, Copy)]
enum Fault {
    AppliedUnknown,
    UnappliedUnknown,
    BeforeDrain,
    BeforeIntentDelete,
}

struct InterruptedMigration {
    inner: Arc<ReplicatedTableKvBridge>,
    fault: Fault,
    commits: AtomicUsize,
}

impl KvDurabilityPort for InterruptedMigration {
    fn before_write(&self, scope: u64) -> Result<()> {
        if matches!(self.fault, Fault::BeforeDrain) && self.commits.load(Ordering::Relaxed) == 1 {
            return Err(Error::Backend(
                "interrupted before draining the intent".into(),
            ));
        }
        self.inner.before_write(scope)
    }

    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        let call = self.commits.fetch_add(1, Ordering::Relaxed);
        match (call, self.fault) {
            (0, Fault::UnappliedUnknown) => {
                return Err(Error::OutcomeUnknown("rewrite did not apply".into()));
            }
            (1, Fault::BeforeIntentDelete) => {
                return Err(Error::Backend(
                    "interrupted before deleting the intent".into(),
                ));
            }
            _ => {}
        }
        let applied = self.inner.commit_kv_ops(scope, ops)?;
        if call == 0 && matches!(self.fault, Fault::AppliedUnknown) {
            return Err(Error::OutcomeUnknown("rewrite applied".into()));
        }
        Ok(applied)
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
    let release_prefix = keys::spfresh_dir_release_prefix(tid, index_id)?;
    let dim = 1024;
    let query = vec_req(tid, "vec-idx", vec![1.0; dim], 1);
    let mut expected = Vec::new();
    let faults = [
        Fault::AppliedUnknown,
        Fault::UnappliedUnknown,
        Fault::BeforeDrain,
        Fault::BeforeIntentDelete,
    ];
    for (shard, fault) in faults.into_iter().enumerate() {
        let engine = &cluster.primary_engines[shard];
        engine.create_table(&full_schema(
            tid,
            "legacy-vectors",
            QuantizationKind::Float32,
            dim as u16,
            7,
        ))?;
        put_v(engine, tid, "pk", 1, vec![1.0 + shard as f32; dim])?;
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
        let original = engine.store().snapshot()?.get(&dir_key)?.unwrap();
        let original_ptrs = decode_slab_row_ptrs(&original)?;
        assert_eq!(original_ptrs.len(), 1);
        let legacy = legacy_directory(&directory)?;
        let legacy_ptr = cluster.slab.put(&legacy)?;
        // A separate reference exposes any second decrement when the intent is replayed.
        cluster.slab.pin(&legacy_ptr)?;
        let mut legacy_raw = vec![ROW_TAG_SLAB];
        legacy_ptr.encode_into(&mut legacy_raw)?;
        expected.push((
            directory.encode()?,
            hit.key,
            hit.score.to_bits(),
            legacy_ptr,
            fault,
        ));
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
                &[KvOp::Put(&dir_key, &legacy_raw), KvOp::Delete(&stamp_key)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
        }
        cluster.slab.release_batch(&original_ptrs)?;
    }

    cluster.restart();
    for (shard, (encoded, _, _, legacy_ptr, fault)) in expected.iter().enumerate() {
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

        let bridge = Arc::new(InterruptedMigration {
            inner: ReplicatedTableKvBridge::primary(Arc::clone(&primary), Arc::clone(&follower)),
            fault: *fault,
            commits: AtomicUsize::new(0),
        });
        let interrupted = TableEngine::with_bridge(
            Arc::clone(&primary),
            bridge,
            slab,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let result = interrupted.activate_vector_directory_format();
        match fault {
            Fault::AppliedUnknown | Fault::UnappliedUnknown => {
                assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
            }
            Fault::BeforeDrain | Fault::BeforeIntentDelete => {
                assert!(matches!(result, Err(Error::Backend(_))));
            }
        }
        let applied = !matches!(fault, Fault::UnappliedUnknown);
        for store in [&primary, &follower] {
            let snap = store.snapshot()?;
            let raw = snap.get(&dir_key)?.unwrap();
            let ptrs = decode_slab_row_ptrs(&raw)?;
            assert_eq!(ptrs.len(), 1);
            let bytes = decode_raw_or_slab(cluster.slab.as_ref(), &raw)?;
            if applied {
                assert_ne!(ptrs[0], *legacy_ptr);
                assert_eq!(bytes.as_ref(), encoded);
            } else {
                assert_eq!(ptrs[0], *legacy_ptr);
                assert_ne!(bytes.as_ref(), encoded);
            }
            assert!(snap.get(&stamp_key)?.is_none());
            let page = snap.scan_prefix(&release_prefix, None, 1)?;
            assert_eq!(page.entries.len(), usize::from(applied));
        }
        assert!(matches!(
            fenced.vector_query(&query),
            Err(Error::Corruption(_))
        ));
    }

    cluster.restart();
    let mut unapplied_content = None;
    for (shard, (encoded, key, distance, legacy_ptr, fault)) in expected.into_iter().enumerate() {
        let (owner, replica): (&Arc<Store>, &Arc<Store>) = if shard % 2 == 1 {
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
        let engine = TableEngine::with_bridge(
            Arc::clone(owner),
            bridge,
            slab,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let refs_before = slab_live_extent_count(&cluster.slab);
        engine.activate_vector_directory_format()?;
        engine.activate_vector_directory_format()?;
        let expected_release =
            u64::from(matches!(fault, Fault::AppliedUnknown | Fault::BeforeDrain));
        assert_eq!(
            slab_live_extent_count(&cluster.slab),
            refs_before - expected_release
        );
        for store in [owner, replica] {
            let snap = store.snapshot()?;
            let dir =
                load_centroid_directory(&snap, cluster.slab.as_ref(), tid, index_id)?.unwrap();
            assert_eq!(
                snap.get(&stamp_key)?.as_deref(),
                Some(DIRECTORY_FORMAT_STAMP.as_slice())
            );
            assert!(
                snap.scan_prefix(&release_prefix, None, 1)?
                    .entries
                    .is_empty()
            );
            assert_eq!(dir.config.nlist_target, NlistTarget::Configured(7));
            assert_eq!(dir.encode()?, encoded);
        }
        let cas = cluster.slab.cas_index();
        let hit = engine.vector_query(&query)?.hits.remove(0);
        assert_eq!((hit.key, hit.score.to_bits()), (key, distance));
        assert_eq!(
            SpfreshMaintainer::new(&engine)
                .maintain_once(tid, "vec-idx")?
                .compacted_vectors,
            1
        );
        engine.delete_table(tid)?;
        assert_eq!(cas.lookup_live_ptr(legacy_ptr.content_id), Some(legacy_ptr));
        cluster.slab.release(&legacy_ptr)?;
        if matches!(fault, Fault::UnappliedUnknown) {
            unapplied_content = Some(ContentId::from_bytes(&encoded));
        }
    }
    // Drop all directories and test pins before inspecting the known residual, since
    // delta-compressed extents can pin other extents as bases.
    let cas = cluster.slab.cas_index();
    let staged = cas.lookup_live_ptr(unapplied_content.unwrap()).unwrap();
    // Remove the single test-observed staged reference tracked by #1612.
    cluster.slab.release(&staged)?;
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
    Ok(())
}
