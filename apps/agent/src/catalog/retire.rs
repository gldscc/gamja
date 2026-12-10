//! Unified crash-resumable Dataset Retirement State Machine (`retire/<kind>/<dataset>`)
//! for `Bucket`, `Registry`, and `Share` containers.

use super::{
    Catalog,
    active::{RetireKind, RetirePhase, RetiredRecord, decode, encode, retire_key},
    kv_store::{KvCondition, KvMutation, put_kv},
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

const RETIRE_PAYLOAD_BATCH: usize = 32;
const RETIRE_KV_BATCH: usize = 64;

impl Catalog {
    /// Commit `retire/*` bookkeeping through the epoch-advancing catalog write path. Retirement
    /// records never enter `active`, so this replica's cache observes its own commit.
    fn commit_retire(&self, changes: Vec<KvMutation>) -> Result<()> {
        let committed = self.records.commit(|_| Ok(changes))?;
        self.observe_commit(&committed);
        Ok(())
    }

    pub(in crate::catalog) fn owning_owner(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<pool::approval::Owner>> {
        if self.root_nfs_dataset == Some(dataset.0) {
            Ok(Arc::clone(&self.pool))
        } else {
            let shard = self.microstore_router.shard_for_dataset_healthy(dataset)?;
            Ok(Arc::clone(&shard.owner))
        }
    }

    /// Enqueue a `Registry` dataset into the unified crash-resumable `retire/registry/<dataset>`
    /// retirement FSM after fencing active writes.
    pub fn retire_registry_dataset(&self, dataset: DatasetId) -> Result<()> {
        let _mutation = self.mutation.lock();
        let _closed = self.gates[dataset.0 as usize % 64].close()?;
        let key = retire_key(RetireKind::Registry, dataset.0);
        let record = RetiredRecord {
            kind: RetireKind::Registry,
            dataset: dataset.0,
            container_key: None,
            phase: RetirePhase::DrainPayload,
            after: None,
        };
        self.commit_retire(vec![put_kv(key, encode(&record)?)])?;
        if let Ok(owner) = self.owning_owner(dataset) {
            owner.pool().evict_dataset_caches(dataset);
        }
        Ok(())
    }

    /// Execute one bounded crash-resumable retirement step for the next pending `retire/*` entry.
    pub fn retire_step(&self) -> Result<()> {
        let _ = self.retire_step_once()?;
        Ok(())
    }

    /// Execute one bounded retirement step; returns `true` if a pending retirement record was advanced.
    pub fn retire_step_once(&self) -> Result<bool> {
        let (keys, _) = self.records.list("retire/", None, 1)?;
        let Some(key) = keys.first() else {
            return Ok(false);
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(false);
        };
        let mut retired: RetiredRecord = decode(&bytes)?;
        let ds = DatasetId(retired.dataset);
        let owner = self.owning_owner(ds)?;
        let pool = owner.pool();

        match retired.phase {
            RetirePhase::DrainPayload => {
                if retired.kind == RetireKind::Share {
                    if pool.contains_filesystem(ds)? {
                        let fs = if self.root_nfs_dataset == Some(ds.0) {
                            self.pool.filesystem(ds, false)?
                        } else {
                            self.microstore_router
                                .shard_for_dataset_healthy(ds)?
                                .filesystem(ds, false)?
                        };
                        fs.reconcile()?;
                        fs.resume_reclamation();
                        let next_orphan = fs.reap_orphans(retired.after, RETIRE_PAYLOAD_BATCH)?;
                        if next_orphan.is_some() {
                            retired.after = next_orphan;
                            self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                            return Ok(true);
                        }
                        let drained = fs.drain_for_retirement_batch(RETIRE_PAYLOAD_BATCH)?;
                        if drained > 0 {
                            retired.after = None;
                            self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                            return Ok(true);
                        }
                    }
                    retired.after = None;
                    retired.phase = RetirePhase::PurgeMetadata;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                } else {
                    let obj_drained = pool.drain_dataset_objects_batch(ds, RETIRE_PAYLOAD_BATCH)?;
                    let blob_drained = pool.purge_dataset_blobs_batch(ds, RETIRE_PAYLOAD_BATCH)?;
                    if obj_drained == 0 && blob_drained == 0 {
                        retired.phase = RetirePhase::PurgeMetadata;
                    }
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                }
            }
            RetirePhase::PurgeMetadata => {
                let blob_deleted = pool.purge_dataset_blobs_batch(ds, RETIRE_KV_BATCH)?;
                let meta_deleted = pool.purge_dataset_metadata_batch(ds, RETIRE_KV_BATCH)?;
                if blob_deleted == 0 && meta_deleted == 0 {
                    retired.phase =
                        if retired.kind == RetireKind::Share || pool.contains_filesystem(ds)? {
                            RetirePhase::PurgeFilesystem
                        } else {
                            RetirePhase::Finalize
                        };
                }
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::PurgeFilesystem => {
                self.remove_file_entry(ds.0);
                let fs_deleted = pool.purge_filesystem_dataset_batch(ds, RETIRE_KV_BATCH)?;
                if fs_deleted == 0 {
                    retired.phase = RetirePhase::Finalize;
                }
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::Finalize => {
                self.remove_file_entry(ds.0);
                pool.evict_dataset_caches(ds);
                if let Some(hook) = self.on_dataset_retired.load().as_deref() {
                    hook(ds);
                }
                let residuals = pool.dataset_residual_counts(ds)?;
                if !residuals.is_zero() {
                    retired.phase = RetirePhase::DrainPayload;
                    retired.after = None;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok(true);
                }
                let mut changes = vec![KvMutation {
                    key: key.clone(),
                    condition: KvCondition::Any,
                    value: None,
                }];
                if let Some(container_k) = retired.container_key {
                    changes.push(KvMutation {
                        key: container_k,
                        condition: KvCondition::Any,
                        value: None,
                    });
                }
                self.microstore_router.unpin_dataset(ds)?;
                self.commit_retire(changes)?;
            }
        }
        Ok(true)
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions.
    pub fn retire_all_until_done(&self, max_steps: usize) -> Result<usize> {
        let mut steps = 0usize;
        while steps < max_steps && self.retire_step_once()? {
            steps += 1;
        }
        if steps == max_steps && !self.records.list("retire/", None, 1)?.0.is_empty() {
            return Err(Error::ResourceExhausted(
                "dataset retirement exceeded step budget".into(),
            ));
        }
        Ok(steps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        containers::{Create, Directory, Kind, UploadActivity},
        files::FileKind,
    };

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    fn open_catalog(
        img: &std::path::Path,
    ) -> Result<(
        Arc<pool::approval::Owner>,
        crate::lifecycle::ApprovalWorkers,
        Arc<Catalog>,
    )> {
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img.to_path_buf()],
            volume::Limits::default(),
        )?);
        let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(Arc::clone(
            &owner,
        ))?);
        let catalog = Catalog::open(
            Arc::clone(&owner),
            router,
            &toml::from_str("devices = []").unwrap(),
            None,
            Arc::new(NoUploads),
        )?;
        Ok((owner, approval, catalog))
    }

    #[test]
    fn unified_retirement_fsm_reclaims_bucket_registry_and_share_to_exact_zero() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("retire-fsm.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let (owner, approval, catalog) = open_catalog(&img)?;

        // 1. Bucket: create, put & delete object (leaving OP_COUNTERS/OPERATIONS/retired), delete, retire.
        let bucket = catalog.create(Create {
            kind: Kind::Bucket,
            name: "alpha-bucket".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let b_ds = DatasetId(bucket.dataset);
        let objects = owner.user_objects();
        objects.put_object_bytes(
            b_ds,
            "k1",
            &vec![0x11u8; 128 * 1024],
            model::ObjectCondition::Missing,
            b"meta",
        )?;
        objects.delete_object(b_ds, "k1", model::ObjectCondition::Any)?;
        catalog.delete(Kind::Bucket, "alpha-bucket", bucket.revision)?;
        // Fenced while phase == "deleting": cannot recreate or enter before retirement finishes.
        assert!(matches!(
            catalog.create(Create {
                kind: Kind::Bucket,
                name: "alpha-bucket".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(catalog.enter(b_ds), Err(Error::NotFound)));

        // 2. Registry: write objects under a dedicated registry dataset and retire via unified FSM.
        let reg_ds = DatasetId(7777);
        objects.put_object_bytes(
            reg_ds,
            "blobs/sha256/deadbeef",
            &vec![0x22u8; 128 * 1024],
            model::ObjectCondition::Missing,
            b"oci",
        )?;
        catalog.retire_registry_dataset(reg_ds)?;

        // 3. Share: create share, write file, unlink while open, close, delete share, retire.
        let share = catalog.create(Create {
            kind: Kind::Share,
            name: "gamma-share".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let s_ds = DatasetId(share.dataset);
        let fs = catalog.filesystem_by_dataset(s_ds, false)?;
        let ino = fs.create_node(1, "doc.bin", FileKind::File, &Default::default(), None)?;
        fs.write(ino, 0, &vec![0x33u8; 128 * 1024])?;
        fs.remove(1, "doc.bin")?;
        drop(fs);
        catalog.delete(Kind::Share, "gamma-share", share.revision)?;

        // Advance one step, then simulate crash & reopen Catalog to prove crash-resumability!
        assert!(catalog.retire_step_once()?);
        drop(objects);
        drop(catalog);
        drop(approval);
        drop(owner);

        let (owner, _approval, catalog) = open_catalog(&img)?;
        let steps = catalog.retire_all_until_done(256)?;
        assert!(steps > 0);

        // Verify EXACT ZERO residual keys across metadata, blob, filesystem, and catalogue
        // for Bucket, Registry, and Share, plus 0 leaked slab bytes and 0 catalog/retire keys!
        for ds in [b_ds, reg_ds, s_ds] {
            let counts = owner.pool().dataset_residual_counts(ds)?;
            assert!(
                counts.is_zero(),
                "dataset {ds:?} leaked storage residuals: {counts:?}"
            );
        }
        assert_eq!(
            owner
                .pool()
                .blob()
                .fabric()
                .map(|f| f.cas_index().live_bytes())
                .unwrap_or(0),
            0,
            "zero leaked slab refcounts after retiring Bucket, Registry, and Share"
        );
        assert!(catalog.records.list("retire/", None, 10)?.0.is_empty());
        assert!(catalog.records.load("bucket/alpha-bucket")?.is_none());
        assert!(catalog.records.load("share/gamma-share")?.is_none());

        // Container name can be cleanly recreated once retirement completes.
        let recreated = catalog.create(Create {
            kind: Kind::Bucket,
            name: "alpha-bucket".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        assert_ne!(recreated.dataset, bucket.dataset);
        Ok(())
    }
}
