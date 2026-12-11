use super::super::persist::{
    commit_owned_ops, directory_format_key, encode_manifest, manifest_key, read_manifest,
};
use super::*;
use crate::storage::RdbStoreRouter;
use contracts::storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops};
use model::binary::{seal_blake3_frame, verify_blake3_frame};
use std::sync::atomic::{AtomicUsize, Ordering};
use vector::spfresh::{DIRECTORY_MAGIC, NlistTarget};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};

struct TestRouter(Arc<TestDurability>);

impl RdbStoreRouter for TestRouter {
    fn store_for_shard(&self, _: &[u8]) -> Result<Arc<Store>> {
        Ok(Arc::clone(&self.0.stores[0]))
    }

    fn durability_for_store(&self, _: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
        Ok(self.0.clone())
    }
}

struct TestDurability {
    stores: [Arc<Store>; 2],
    fail_at: usize,
    calls: AtomicUsize,
    writable: bool,
}

impl KvDurabilityPort for TestDurability {
    fn before_write(&self, _: u64) -> Result<()> {
        if !self.writable {
            return Err(Error::Conflict("replica is fenced".into()));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _: u64, bytes: &[u8]) -> Result<bool> {
        self.before_write(0)?;
        if self.calls.fetch_add(1, Ordering::Relaxed) == self.fail_at {
            return Err(Error::Backend("interrupted before the format stamp".into()));
        }
        let batch = decode_tkv1_ops(bytes, &Tkv1Limits::default(), |_| true)?;
        let ops: Vec<_> = batch
            .iter()
            .map(|op| match *op {
                KvBatchOp::Put(k, v) => KvOp::Put(k, v),
                KvBatchOp::Delete(k) => KvOp::Delete(k),
                _ => unreachable!("expected unconditional KV operations"),
            })
            .collect();
        for store in &self.stores {
            store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
        }
        Ok(true)
    }
}

fn registry(
    owner: &Arc<Store>,
    replica: &Arc<Store>,
    writable: bool,
    fail_at: usize,
) -> VectorIndexRegistry {
    let durability = Arc::new(TestDurability {
        stores: [Arc::clone(owner), Arc::clone(replica)],
        fail_at,
        calls: AtomicUsize::new(0),
        writable,
    });
    VectorIndexRegistry::with_router(Arc::new(TestRouter(durability)))
}

fn reopen(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::open(&[dir.path().join(name)]).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

fn legacy_directory(v2: &[u8]) -> Vec<u8> {
    let body = verify_blake3_frame(v2, &DIRECTORY_MAGIC, 0).unwrap();
    let mut legacy = Vec::from(1u32.to_le_bytes());
    legacy.extend_from_slice(&body[4..23]);
    legacy.push(0);
    legacy.extend_from_slice(&body[26..]);
    seal_blake3_frame(&DIRECTORY_MAGIC, &legacy)
}

#[test]
fn rdb_directory_upgrade_resumes_after_restart_and_follower_takeover() {
    let dir = tempfile::tempdir().unwrap();
    let slab = CountingSlab::default();
    let rows = sample_vectors(16);
    for shard in 0..4 {
        let p_name = format!("vector-p{shard}.img");
        let f_name = format!("vector-f{shard}.img");
        let query = || VectorQueryParams {
            query: &rows[1].1,
            metric: DistanceMetric::L2,
            top_k: 3,
        };
        let method = if shard % 2 == 0 {
            IndexMethod::Hnsw
        } else {
            IndexMethod::Spfresh
        };
        let meta = test_meta(method, shard + 1);
        let key = (meta.db_id, meta.index_oid);

        let (expected, original) = {
            let primary = Arc::new(open_test_store(&dir, &p_name));
            let follower = Arc::new(open_test_store(&dir, &f_name));
            let registry = registry(&primary, &follower, true, usize::MAX);
            registry
                .build_index(&meta, 4, &rows, None, &primary, &slab)
                .unwrap();
            let expected = registry
                .search_top_k(key, &primary, &slab, query())
                .unwrap();
            let mut manifest = read_manifest(&primary, key).unwrap().unwrap();
            let ptr = manifest.dir_extent_ptr.unwrap();
            let original = slab.get(&ptr).unwrap();
            manifest.dir_extent_ptr = Some(slab.put(&legacy_directory(&original)).unwrap());
            let durability = registry.durability_for(&primary).unwrap();
            commit_owned_ops(
                &primary,
                durability.as_ref(),
                &[
                    (manifest_key(key), Some(encode_manifest(&manifest).unwrap())),
                    (directory_format_key(key), None),
                ],
            )
            .unwrap();
            slab.release(&ptr).unwrap();
            (expected, original)
        };

        {
            let primary = reopen(&dir, &p_name);
            let follower = reopen(&dir, &f_name);
            let fenced = registry(&follower, &primary, false, usize::MAX);
            assert!(fenced.hydrate_index(key, &follower, &slab).is_err());
            let interrupted = registry(&primary, &follower, true, 1);
            assert!(interrupted.hydrate_index(key, &primary, &slab).is_err());
            let ptr = read_manifest(&follower, key)
                .unwrap()
                .unwrap()
                .dir_extent_ptr
                .unwrap();
            assert_eq!(slab.get(&ptr).unwrap(), original);
            assert!(
                follower
                    .snapshot()
                    .unwrap()
                    .get(&directory_format_key(key))
                    .unwrap()
                    .is_none()
            );
            assert!(fenced.hydrate_index(key, &follower, &slab).is_err());
        }

        let (owner, replica) = if shard % 2 == 0 {
            (reopen(&dir, &p_name), reopen(&dir, &f_name))
        } else {
            (reopen(&dir, &f_name), reopen(&dir, &p_name))
        };
        let promoted = registry(&owner, &replica, true, usize::MAX);
        let standby = registry(&replica, &owner, false, usize::MAX);
        for (registry, store) in [(&promoted, &owner), (&standby, &replica)] {
            assert_eq!(
                registry.search_top_k(key, store, &slab, query()).unwrap(),
                expected
            );
            let indexes = registry.indexes.read();
            let directory = &indexes[&key].directory;
            assert_eq!(directory.config.nlist_target, NlistTarget::Unconfigured);
            assert_eq!(directory.encode().unwrap(), original);
        }
        assert_eq!(slab.live_extents(), 1);
        assert_eq!(slab.live_refcounts(), 1);
        promoted.drop_index(key, &owner, &slab).unwrap();
        for store in [owner, replica] {
            assert_eq!(rdb_kv_count(&store), 0);
        }
        assert_eq!(slab.live_extents(), 0);
        assert_eq!(slab.live_refcounts(), 0);
    }
}
