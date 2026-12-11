//! Unified crash-resumable Dataset Retirement State Machine (`retire/<kind>/<dataset>`)
//! for `Bucket`, `Registry`, and `Share` containers.

use super::{
    Catalog,
    active::{RetirePhase, RetiredRecord, decode, encode},
    kv_store::{KvCondition, KvMutation, put_kv},
};
use contracts::{
    containers::{RETIRE_RECORD_PREFIX, RetireKind},
    ops::quota_dataset_bytes_key,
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

    fn commit_retire_with_raw_deletes(
        &self,
        changes: Vec<KvMutation>,
        raw_deletes: &[&[u8]],
    ) -> Result<()> {
        let committed = self
            .records
            .commit_with_raw_deletes(|_| Ok(changes), raw_deletes)?;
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
        let key = RetireKind::Registry.record_key(dataset.0);
        let record = RetiredRecord {
            kind: RetireKind::Registry,
            dataset: dataset.0,
            container_key: None,
            phase: RetirePhase::DrainPayload,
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
    /// Fail the next Finalize batch commit for `dataset` (deterministic retirement fault tests).
    #[cfg(test)]
    pub(crate) fn fail_next_finalize_commit(&self, dataset: DatasetId) {
        tests::arm_finalize_failure(dataset);
    }

    /// Whether the next retirement step is `RetirePhase::Finalize` (deterministic fault tests).
    #[cfg(test)]
    pub(crate) fn next_retire_step_is_finalize(&self) -> Result<bool> {
        let (keys, _) = self.records.list(RETIRE_RECORD_PREFIX, None, 1)?;
        let Some(key) = keys.first() else {
            return Ok(false);
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(false);
        };
        let retired: RetiredRecord = decode(&bytes)?;
        Ok(retired.phase == RetirePhase::Finalize)
    }

    pub fn retire_step_once(&self) -> Result<bool> {
        Ok(self.retire_step_with_finalized()?.0)
    }

    /// Execute one bounded retirement step; returns `(advanced, finalized_dataset)` where
    /// `finalized_dataset` is `Some(ds)` when `ds` completed `RetirePhase::ReleaseRoute`.
    pub fn retire_step_with_finalized(&self) -> Result<(bool, Option<DatasetId>)> {
        let (keys, _) = self.records.list(RETIRE_RECORD_PREFIX, None, 1)?;
        let Some(key) = keys.first() else {
            return Ok((false, None));
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok((false, None));
        };
        let mut retired: RetiredRecord = decode(&bytes)?;
        let ds = DatasetId(retired.dataset);
        let owner = self.owning_owner(ds)?;
        let pool = owner.pool();

        match retired.phase {
            RetirePhase::DrainPayload => {
                let outbox_purged = pool.purge_dataset_outbox_batch(ds, RETIRE_KV_BATCH)?;
                if outbox_purged > 0 {
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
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
                        // The fenced dataset is no longer a live namespace. Its bounded
                        // payload drain can leave dangling directory entries across a crash;
                        // never run the live tree/orphan reaper over that partial namespace.
                        let drained = fs.drain_for_retirement_batch(RETIRE_PAYLOAD_BATCH)?;
                        if drained > 0 {
                            self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                            return Ok((true, None));
                        }
                    }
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
                let outbox_deleted = pool.purge_dataset_outbox_batch(ds, RETIRE_KV_BATCH)?;
                if outbox_deleted > 0 {
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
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
                let residuals = pool.dataset_residual_counts(ds)?;
                if !residuals.storage_is_zero() {
                    retired.phase = RetirePhase::DrainPayload;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
                // The route pin stays until the counter is gone, so a failed or interrupted
                // batch below retries against the same owner regardless of current placement.
                let quota_key = quota_dataset_bytes_key(ds);
                let colocated_on_catalog_shard = Arc::ptr_eq(&owner, &self.pool);
                if !colocated_on_catalog_shard {
                    if residuals.quota_counter_present {
                        owner.runtime().delete_dataset_quota_counter(ds)?;
                    }
                    if !pool.dataset_residual_counts(ds)?.is_zero() {
                        retired.phase = RetirePhase::DrainPayload;
                        self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                        return Ok((true, None));
                    }
                }
                let container_key = retired.container_key.take();
                retired.phase = RetirePhase::ReleaseRoute;
                let mut changes = vec![put_kv(key.clone(), encode(&retired)?)];
                if let Some(container_k) = container_key {
                    changes.push(KvMutation {
                        key: container_k,
                        condition: KvCondition::Any,
                        value: None,
                    });
                }
                #[cfg(test)]
                tests::take_finalize_failure(ds)?;
                if colocated_on_catalog_shard {
                    self.commit_retire_with_raw_deletes(changes, &[&quota_key])?;
                } else {
                    self.commit_retire(changes)?;
                }
            }
            RetirePhase::ReleaseRoute => {
                self.microstore_router.unpin_dataset(ds)?;
                self.commit_retire(vec![KvMutation {
                    key: key.clone(),
                    condition: KvCondition::Any,
                    value: None,
                }])?;
                return Ok((true, Some(ds)));
            }
        }
        Ok((true, None))
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions.
    pub fn retire_all_until_done(&self, max_steps: usize) -> Result<usize> {
        Ok(self.retire_all_with_finalized(max_steps)?.0)
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions, returning
    /// `(steps, finalized_datasets)`.
    pub fn retire_all_with_finalized(&self, max_steps: usize) -> Result<(usize, Vec<DatasetId>)> {
        let mut steps = 0usize;
        let mut finalized = Vec::new();
        while steps < max_steps {
            let (advanced, maybe_ds) = self.retire_step_with_finalized()?;
            if !advanced {
                break;
            }
            if let Some(ds) = maybe_ds {
                finalized.push(ds);
            }
            steps += 1;
        }
        if steps == max_steps
            && !self
                .records
                .list(RETIRE_RECORD_PREFIX, None, 1)?
                .0
                .is_empty()
        {
            return Err(Error::ResourceExhausted(
                "dataset retirement exceeded step budget".into(),
            ));
        }
        Ok((steps, finalized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        containers::{Create, Directory, Kind, UploadActivity},
        files::FileKind,
    };

    static FINALIZE_FAILURES: parking_lot::Mutex<Vec<DatasetId>> =
        parking_lot::Mutex::new(Vec::new());

    pub(super) fn arm_finalize_failure(dataset: DatasetId) {
        FINALIZE_FAILURES.lock().push(dataset);
    }

    pub(super) fn take_finalize_failure(dataset: DatasetId) -> Result<()> {
        let mut armed = FINALIZE_FAILURES.lock();
        match armed.iter().position(|armed| *armed == dataset) {
            Some(index) => {
                armed.remove(index);
                Err(Error::Io(std::io::Error::other(
                    "injected retirement finalize commit failure",
                )))
            }
            None => Ok(()),
        }
    }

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
        assert!(
            catalog
                .records
                .list(RETIRE_RECORD_PREFIX, None, 10)?
                .0
                .is_empty()
        );
        assert!(catalog.records.load("bucket/alpha-bucket")?.is_none());
        assert!(catalog.records.load("share/gamma-share")?.is_none());

        // Container name can be cleanly recreated once retirement completes.
        let recreated = create_bucket(&catalog, "alpha-bucket")?;
        assert_ne!(recreated.dataset, bucket.dataset);
        Ok(())
    }

    fn create_bucket(catalog: &Catalog, name: &str) -> Result<contracts::containers::Container> {
        catalog.create(Create {
            kind: Kind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
    }

    fn enqueue_deferred_commit(
        owner: &pool::approval::Owner,
        dataset: DatasetId,
        key: &str,
        body: &[u8],
    ) -> Result<(model::OperationId, model::PreparedReceipt)> {
        use contracts::{BlobPort, MetadataPort, NamespacePort};
        let meta = owner.pool().metadata();
        let blob = owner.pool().blob();
        let req = model::UploadRequest {
            dataset_id: dataset,
            operation_id: meta.allocate_operation(dataset)?,
            key: key.into(),
            expected_generation: 0,
        };
        meta.begin_upload(&req)?;
        let receipt = blob.prepare(dataset, req.operation_id, &mut std::io::Cursor::new(body))?;
        meta.commit_upload(&req, &receipt)?;
        Ok((req.operation_id, receipt))
    }

    fn enqueue_deferred_abort(
        owner: &pool::approval::Owner,
        dataset: DatasetId,
        key: &str,
        body: &[u8],
    ) -> Result<model::OperationId> {
        use contracts::{BlobPort, MetadataPort, NamespacePort};
        let meta = owner.pool().metadata();
        let blob = owner.pool().blob();
        let req = model::UploadRequest {
            dataset_id: dataset,
            operation_id: meta.allocate_operation(dataset)?,
            key: key.into(),
            expected_generation: 0,
        };
        meta.begin_upload(&req)?;
        blob.prepare(dataset, req.operation_id, &mut std::io::Cursor::new(body))?;
        meta.abort_upload(dataset, req.operation_id)?;
        Ok(req.operation_id)
    }

    #[test]
    fn retirement_with_deferred_decisions_reopens_at_every_boundary_and_replays_unrelated()
    -> Result<()> {
        use contracts::DecisionOutbox;

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("retire-deferred-replay.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let (mut owner, mut approval, mut catalog) = open_catalog(&img)?;

        // 1. Live unrelated bucket that receives fresh deferred decisions at every boundary.
        let live_ds = DatasetId(create_bucket(&catalog, "live-bucket")?.dataset);

        // 2. Retiring bucket: deferred commit (object deleted before bucket delete) + deferred abort.
        let retiring_bucket = create_bucket(&catalog, "retiring-bucket")?;
        let b_ds = DatasetId(retiring_bucket.dataset);
        enqueue_deferred_commit(&owner, b_ds, "deleted-after-deferred", b"bucket-body")?;
        owner.user_objects().delete_object(
            b_ds,
            "deleted-after-deferred",
            model::ObjectCondition::Any,
        )?;
        enqueue_deferred_abort(&owner, b_ds, "aborted-upload", b"aborted-body")?;
        catalog.delete(Kind::Bucket, "retiring-bucket", retiring_bucket.revision)?;

        // 3. Retiring registry dataset: multi-batch (> RETIRE_KV_BATCH) deferred commits + abort.
        let reg_ds = DatasetId(8888);
        for i in 0..(RETIRE_KV_BATCH + 2) {
            enqueue_deferred_commit(&owner, reg_ds, &format!("blob-{i}"), b"reg-body")?;
        }
        enqueue_deferred_abort(&owner, reg_ds, "reg-abort", b"reg-abort-body")?;
        catalog.retire_registry_dataset(reg_ds)?;

        // Step through every retirement boundary, injecting a deferred decision on `live_ds`
        // before each crash/reopen and verifying reopen succeeds and replays `live_ds`.
        let mut step = 0usize;
        loop {
            let live_key = format!("live-step-{step}");
            let (live_op, _) = enqueue_deferred_commit(&owner, live_ds, &live_key, b"live-data")?;

            let advanced = catalog.retire_step_once()?;
            drop(catalog);
            drop(approval);
            drop(owner);

            let (next_owner, next_approval, next_catalog) = open_catalog(&img)?;
            owner = next_owner;
            approval = next_approval;
            catalog = next_catalog;

            // Unrelated live dataset decision MUST have replayed and cleared outbox on reopen.
            assert!(
                owner.pool().metadata().scan_outbox(None, 128)?.is_empty(),
                "outbox must be drained after reopen at boundary {step}"
            );
            let mut cursor = None;
            let mut found_kind = None;
            loop {
                let page = owner.pool().blob().scan_stages(cursor, 128)?;
                if let Some(stage) = page
                    .stages
                    .iter()
                    .find(|s| s.dataset_id == live_ds && s.operation_id == live_op)
                {
                    found_kind = Some(stage.kind);
                    break;
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert_eq!(found_kind, Some(pool::blob::StageKind::Committed));

            if !advanced {
                break;
            }
            step += 1;
            assert!(step < 64, "retirement did not converge within 64 steps");
        }

        assert!(step >= 4, "expected multiple retirement boundaries");
        for ds in [b_ds, reg_ds] {
            let counts = owner.pool().dataset_residual_counts(ds)?;
            assert!(
                counts.is_zero(),
                "retiring dataset {ds:?} leaked residuals: {counts:?}"
            );
        }
        assert!(
            catalog
                .records
                .list(RETIRE_RECORD_PREFIX, None, 10)?
                .0
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn reopen_still_fails_closed_for_unexplained_missing_live_blob_state() -> Result<()> {
        use contracts::BlobPort;

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("missing-live-blob.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let (owner, approval, catalog) = open_catalog(&img)?;

        let live_ds = DatasetId(create_bucket(&catalog, "corrupt-live")?.dataset);
        let (_, receipt) = enqueue_deferred_commit(&owner, live_ds, "k", b"live-missing-stage")?;

        // Simulate unexplained missing blob state on a live (non-retiring) dataset.
        owner.pool().blob().reclaim_receipt(&receipt)?;
        drop(catalog);
        drop(approval);
        drop(owner);

        let reopened = pool::approval::Owner::open_for_serving(&[img], volume::Limits::default());
        assert!(
            matches!(reopened, Err(Error::NotFound)),
            "expected NotFound for unexplained missing live blob state, got {}",
            match reopened {
                Ok(_) => "Ok".to_string(),
                Err(e) => format!("{e:?}"),
            }
        );
        Ok(())
    }

    #[test]
    fn registry_retirement_partial_outbox_drain_preserves_payload_until_empty() -> Result<()> {
        use contracts::DecisionOutbox;

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("retire-partial-outbox.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let (owner, approval, catalog) = open_catalog(&img)?;
        let live_ds = DatasetId(create_bucket(&catalog, "live-partial")?.dataset);
        let seed = |owner: &pool::approval::Owner, ds: DatasetId, tag: &str| -> Result<usize> {
            for i in 0..(RETIRE_KV_BATCH + 2) {
                enqueue_deferred_commit(owner, ds, &format!("{tag}-{i}"), b"reg-body")?;
            }
            enqueue_deferred_abort(owner, ds, &format!("{tag}-abort"), b"reg-abort")?;
            owner.pool().blob().dataset_key_count(ds)
        };

        // 1. Partial-drain boundary + reopen: first bounded step leaves 3 retiring + 1 live entry and all blobs intact.
        let reg_reopen = DatasetId(9001);
        let blobs_before = seed(&owner, reg_reopen, "r1")?;
        assert!(blobs_before > 0);
        enqueue_deferred_commit(&owner, live_ds, "live-before-reopen", b"live-body")?;
        catalog.retire_registry_dataset(reg_reopen)?;
        assert!(catalog.retire_step_once()?);
        let rem = owner.pool().metadata().scan_outbox(None, 128)?;
        let ds_of = |d: &model::OperationDecision| match d {
            model::OperationDecision::Pending(u) | model::OperationDecision::Aborted(u) => {
                u.dataset_id
            }
            model::OperationDecision::Committed(c) => c.dataset_id,
        };
        assert_eq!(rem.iter().filter(|e| ds_of(e) == reg_reopen).count(), 3);
        assert_eq!(rem.iter().filter(|e| ds_of(e) == live_ds).count(), 1);
        assert_eq!(
            owner.pool().blob().dataset_key_count(reg_reopen)?,
            blobs_before
        );
        drop((catalog, approval, owner));
        let (owner, _approval, catalog) = open_catalog(&img)?;
        assert!(owner.pool().metadata().scan_outbox(None, 128)?.is_empty());
        while catalog.retire_step_once()? {}
        assert!(owner.pool().dataset_residual_counts(reg_reopen)?.is_zero());

        // 2. Successive bounded steps without reopening: payload reclamation starts only after outbox is empty.
        let reg_seq = DatasetId(9002);
        let seq_blobs = seed(&owner, reg_seq, "r2")?;
        enqueue_deferred_commit(&owner, live_ds, "live-seq", b"live-body")?;
        catalog.retire_registry_dataset(reg_seq)?;
        assert!(catalog.retire_step_once()?);
        assert_eq!(owner.pool().blob().dataset_key_count(reg_seq)?, seq_blobs);
        assert!(
            owner
                .pool()
                .metadata()
                .has_dataset_outbox_entries(reg_seq)?
        );
        assert!(catalog.retire_step_once()?);
        assert_eq!(owner.pool().blob().dataset_key_count(reg_seq)?, seq_blobs);
        assert!(
            !owner
                .pool()
                .metadata()
                .has_dataset_outbox_entries(reg_seq)?
        );
        assert!(
            owner
                .pool()
                .metadata()
                .has_dataset_outbox_entries(live_ds)?
        );
        assert!(catalog.retire_step_once()?);
        assert!(owner.pool().blob().dataset_key_count(reg_seq)? < seq_blobs);
        while catalog.retire_step_once()? {}
        assert!(owner.pool().dataset_residual_counts(reg_seq)?.is_zero());
        Ok(())
    }
}
