#![forbid(unsafe_code)]
//! `ObjectService` wrapper and `__gamja_shield` `StateStore` adapter for `gamja-agent`.

use super::shield::{AgentShieldRuntime, DEFAULT_AGENT_PRINCIPAL, current_principal};
use crate::lifecycle::resolve_target_datasets;
use contracts::{
    MAX_OBJECT_BATCH, ObjectCloning, ObjectPublication, ObjectService, StateMutation, StatePage,
    StateStore, StateValue,
    events::CloudEvent,
    frames::VerifiedFrameSource,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
    security_shield::{
        MAX_SHIELD_ID_BYTES, MAX_WORM_RETAIN_SECS, QuarantinedPrincipal, ShieldPolicy,
        WORM_DELETE_PREFIX, WORM_RESTORE_KEY, WORM_SEAL_KEY, validate_path_safe_id,
    },
    state::RecordVisit,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectReference, PreparedReceipt,
    PublicationRequest, Result, time::now_ms,
};
use pool::{
    BackupObjectInput, SealWormSnapshotReq, WormLockStore, quota_ilm::is_internal_system_key,
};
use std::{io::Read, sync::Arc};
use transport::{RestoreWormRequest, SealWormRequest};

const MAX_WORM_SEAL_OBJECTS: usize = 4096;
const MAX_WORM_SEAL_BYTES: u64 = 32 * 1024 * 1024;

struct MagicCaptureReader<'a> {
    inner: &'a mut dyn Read,
    sample: [u8; 1024],
    len: usize,
}

impl<'a> MagicCaptureReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            sample: [0u8; 1024],
            len: 0,
        }
    }

    fn sample(&self) -> &[u8] {
        &self.sample[..self.len]
    }
}

impl Read for MagicCaptureReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.len < self.sample.len() && n > 0 {
            let take = (self.sample.len() - self.len).min(n);
            self.sample[self.len..self.len + take].copy_from_slice(&buf[..take]);
            self.len += take;
        }
        Ok(n)
    }
}

struct ShieldPreparingPut {
    inner: Box<dyn PreparingPut>,
    shield: Arc<AgentShieldRuntime>,
    dataset: DatasetId,
    key: String,
    principal: String,
    magic: [u8; 16],
    magic_len: usize,
}

impl PreparingPut for ShieldPreparingPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        if self.magic_len < self.magic.len() && !bytes.is_empty() {
            let take = (self.magic.len() - self.magic_len).min(bytes.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&bytes[..take]);
            self.magic_len += take;
        }
        self.inner.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        let Self {
            inner,
            shield,
            dataset,
            key,
            principal,
            magic,
            magic_len,
        } = *self;
        let is_overwrite = put.condition != ObjectCondition::Missing;
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            shield.observe_put(
                &principal,
                dataset,
                &key,
                &magic[..magic_len],
                &info,
                is_overwrite,
            );
            Ok(info)
        })
    }
}

/// [`ObjectService`] wrapper feeding committed FastCDC/Zstd sizes into [`pool::shield::ShieldDetector`].
pub struct ShieldObjectService {
    inner: Arc<dyn ObjectService>,
    shield: Arc<AgentShieldRuntime>,
}

impl ShieldObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, shield: Arc<AgentShieldRuntime>) -> Self {
        Self { inner, shield }
    }

    fn active_principal(&self) -> Option<String> {
        current_principal()
    }

    fn check_write(&self) -> Result<String> {
        let principal = self
            .active_principal()
            .unwrap_or_else(|| DEFAULT_AGENT_PRINCIPAL.to_owned());
        self.shield.check_write_allowed(&principal)?;
        Ok(principal)
    }

    fn check_read(&self) -> Result<()> {
        if let Some(principal) = self.active_principal() {
            self.shield.check_read_allowed(&principal)?;
        }
        Ok(())
    }
}

impl ObjectService for ShieldObjectService {
    contracts::delegate_object_service!(self => self.inner;
        shard,
        cloning_as_self,
        verified_frames_as_self,
        publication_as_self,
    );
    contracts::delegate_object_service!(
        self => guard self.check_read() => self.inner;
        open_read,
        head_object,
        get_range,
        list_objects,
    );
    contracts::delegate_object_service!(
        self => guard self.check_write() => self.inner;
        rename_object,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let mut reader = MagicCaptureReader::new(input);
        let info = self
            .inner
            .put_object(dataset, key, &mut reader, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            reader.sample(),
            &info,
            condition != ObjectCondition::Missing,
        );
        Ok(info)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let principal = self.check_write()?;
        match self.inner.clone().prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(prep)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(ShieldPreparingPut {
                    inner: prep,
                    shield: Arc::clone(&self.shield),
                    dataset,
                    key: key.to_owned(),
                    principal,
                    magic: [0u8; 16],
                    magic_len: 0,
                }))))
            }
            Some(PutPreparation::Buffered(_)) | None => Ok(None),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            &input[..input.len().min(1024)],
            &info,
            condition != ObjectCondition::Missing,
        );
        Ok(info)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let mut sample = [0u8; 1024];
        let slice = input.as_slice();
        let sample_len = slice.len().min(sample.len());
        sample[..sample_len].copy_from_slice(&slice[..sample_len]);
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            &sample[..sample_len],
            &info,
            condition != ObjectCondition::Missing,
        );
        Ok(info)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let principal = self.check_write()?;
        self.inner.delete_object(dataset, key, condition)?;
        self.shield.observe_delete(&principal, dataset, key);
        Ok(())
    }
}

impl ObjectCloning for ShieldObjectService {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self => guard self.check_write() => self.inner, "object cloning unavailable".into();
        clone_object,
    );
}

impl ObjectPublication for ShieldObjectService {
    contracts::delegate_object_publication!(
        self => self.inner, "publication service unavailable".into();
        lookup_publication,
    );

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        let mut reader = MagicCaptureReader::new(input);
        let info = pub_svc.put_object_once(request, &mut reader)?;
        self.shield.observe_put(
            &principal,
            request.dataset_id,
            &request.key,
            reader.sample(),
            &info,
            request.condition != ObjectCondition::Missing,
        );
        Ok(info)
    }
}

impl VerifiedFrameSource for ShieldObjectService {
    contracts::delegate_verified_frame_source!(
        self => guard self.check_read() => self.inner, fallback_copy
    );
}

/// [`StateStore`] adapter exposing `__gamja_shield` over `:7000` for gateways and ops.
pub struct ShieldStateHandler {
    runtime: Arc<AgentShieldRuntime>,
}

impl ShieldStateHandler {
    pub fn new(runtime: Arc<AgentShieldRuntime>) -> Self {
        Self { runtime }
    }

    fn worm_store(&self) -> WormLockStore {
        WormLockStore::new(self.runtime.blob().store().clone())
    }

    fn handle_worm_seal(&self, bytes: &[u8]) -> Result<()> {
        let req: SealWormRequest = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidArgument("invalid SealWormRequest JSON".into()))?;
        req.validate()?;
        let sealed_at_ms = req.sealed_at_ms.unwrap_or_else(now_ms);
        let retain_secs = match req.retain_until_ms {
            Some(ts) => {
                if ts < sealed_at_ms
                    || ts.saturating_sub(sealed_at_ms) > MAX_WORM_RETAIN_SECS * 1_000
                {
                    return Err(Error::InvalidArgument(
                        "worm retain_until_ms exceeds retention bounds".into(),
                    ));
                }
                ts.saturating_sub(sealed_at_ms).div_ceil(1_000).max(1)
            }
            None => req.retain_secs,
        };
        let lock_id = req.lock_id.clone().unwrap_or_else(|| {
            derive_worm_lock_id(req.target.base_generation, &req.target.snapshot_id)
        });
        let sealed_by = req
            .sealed_by
            .clone()
            .unwrap_or_else(|| DEFAULT_AGENT_PRINCIPAL.to_owned());
        let (objects, pinned_receipts) = self.collect_scope_objects(&req.target.scope)?;
        let seal_req = SealWormSnapshotReq {
            lock_id,
            target: req.target,
            sealed_at_ms,
            retain_secs,
            sealed_by,
            objects,
            pinned_receipts,
        };
        let _ = self.worm_store().seal_worm_snapshot(&seal_req)?;
        Ok(())
    }

    fn handle_worm_restore(&self, bytes: &[u8]) -> Result<()> {
        let req: RestoreWormRequest = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidArgument("invalid RestoreWormRequest JSON".into()))?;
        req.validate()?;
        let worm = self.worm_store();
        if let Some(objects) = self.runtime.objects() {
            let _ = worm.restore_into_object_service(&req.lock_id, objects.as_ref())?;
            return Ok(());
        }
        let restored = worm.restore_from_worm_lock(&req.lock_id)?;
        if !restored.objects.is_empty() {
            return Err(Error::backend_message(
                "object service unavailable for WORM restore",
            ));
        }
        Ok(())
    }

    fn handle_worm_delete(&self, lock_id: &str) -> Result<()> {
        validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        let _ = self
            .worm_store()
            .delete_or_expire_worm_lock(lock_id, now_ms())?;
        Ok(())
    }

    fn collect_scope_objects(
        &self,
        scope: &str,
    ) -> Result<(Vec<BackupObjectInput>, Vec<PreparedReceipt>)> {
        let Some(objects_svc) = self.runtime.objects() else {
            return Ok((Vec::new(), Vec::new()));
        };
        let (selector, prefix) = split_scope_selector(scope);
        let targets = resolve_target_datasets(self.runtime.catalog(), selector);
        if targets.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut objects = Vec::new();
        let mut pinned_receipts = Vec::new();
        let mut total_bytes = 0u64;

        for target in targets {
            let mut after: Option<String> = None;
            loop {
                let page = match objects_svc.list_objects(
                    target.dataset_id,
                    prefix,
                    after.as_deref(),
                    MAX_OBJECT_BATCH,
                ) {
                    Ok(page) => page,
                    Err(Error::NotFound) => break,
                    Err(err) => return Err(err),
                };
                if page.objects.is_empty() {
                    break;
                }
                for obj in &page.objects {
                    if is_internal_system_key(obj.key.as_bytes()) {
                        continue;
                    }
                    if let ObjectReference::Blob(ref receipt) = obj.reference {
                        pinned_receipts.push(receipt.clone());
                    }
                    if objects.len() >= MAX_WORM_SEAL_OBJECTS
                        || total_bytes.saturating_add(obj.size) > MAX_WORM_SEAL_BYTES
                    {
                        continue;
                    }
                    let mut payload = Vec::with_capacity(obj.size as usize);
                    match objects_svc.get_range(obj, 0, obj.size, &mut payload) {
                        Ok(()) => {
                            total_bytes = total_bytes.saturating_add(payload.len() as u64);
                            objects.push(BackupObjectInput {
                                dataset_id: obj.dataset_id.0,
                                key: obj.key.clone(),
                                generation: obj.generation,
                                payload,
                            });
                        }
                        Err(Error::NotFound) => continue,
                        Err(err) => return Err(err),
                    }
                }
                after = page.next_cursor;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok((objects, pinned_receipts))
    }
}

fn split_scope_selector(scope: &str) -> (&str, &str) {
    let trimmed = scope.trim();
    if trimmed == "*" {
        return ("*", "");
    }
    trimmed.split_once('/').unwrap_or((trimmed, ""))
}

fn derive_worm_lock_id(base_generation: u64, snapshot_id: &str) -> String {
    let raw = format!("worm-{base_generation}-{snapshot_id}");
    if raw.len() <= MAX_SHIELD_ID_BYTES {
        raw
    } else {
        raw[..MAX_SHIELD_ID_BYTES].to_owned()
    }
}

impl StateStore for ShieldStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        match key {
            "status" => {
                let raw =
                    serde_json::to_vec(&self.runtime.status_reply()).map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "policy" => {
                let raw = serde_json::to_vec(&self.runtime.detector().policy())
                    .map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "quarantine_list" => {
                let raw = serde_json::to_vec(&self.runtime.quarantine().list())
                    .map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "events" => {
                let raw =
                    serde_json::to_vec(&self.runtime.recent_events()).map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            _ => Ok(None),
        }
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            "policy" => {
                let policy: ShieldPolicy = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ShieldPolicy JSON".into()))?;
                self.runtime.detector().update_policy(policy)
            }
            "quarantine_list" => {
                let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON".into()))?;
                self.runtime.quarantine().replace_list(records)
            }
            "quarantine" => {
                let record: QuarantinedPrincipal = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid QuarantinedPrincipal JSON".into())
                })?;
                self.runtime.quarantine().quarantine(record)
            }
            "event" => {
                let event = CloudEvent::from_json_bytes(bytes)?;
                self.runtime.record_external_event(event)
            }
            WORM_SEAL_KEY => self.handle_worm_seal(bytes),
            WORM_RESTORE_KEY => self.handle_worm_restore(bytes),
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_shield key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(principal) = key.strip_prefix("quarantine/") {
            let _ = self.runtime.quarantine().unquarantine(principal);
            return Ok(());
        }
        if let Some(lock_id) = key.strip_prefix(WORM_DELETE_PREFIX) {
            return self.handle_worm_delete(lock_id);
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_shield remove key".into(),
        ))
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        let keys = self
            .runtime
            .quarantine()
            .list()
            .into_iter()
            .map(|r| format!("quarantine/{}", r.target.principal_id))
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_shield".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Catalog, StateUploadActivity};
    use contracts::{
        BranchId, BranchScope, CreateBranchReq, DeleteBranchReq,
        containers::{Create, Directory, Kind as ContainerKind},
        security_shield::{SHIELD_STATE_NS, WormLockTarget},
    };
    use pool::{
        backup::{is_branch_worm_locked, max_worm_pin_generation, visit_worm_live_receipts},
        branch::BranchStore,
    };
    use std::io::Cursor;
    use transport::{
        ClientConfig, MultiplexServices, ServerConfig, StateClient, StateServices, start_multiplex,
    };

    #[test]
    fn shield_state_worm_e2e_pins_gc_and_branch_blocks_early_delete_and_restores_bytes()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("worm-e2e.img");
        drop(pool::Pool::create_image(
            &image,
            32 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            None,
            volume::Limits::default(),
        )?);
        let uploads = StateUploadActivity::open(owner.as_ref())?;
        let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        cfg.datasets.buckets_enabled = true;
        let catalog = Catalog::open(owner.clone(), &cfg, None, uploads)?;
        let bucket = catalog.create(Create {
            kind: ContainerKind::Bucket,
            name: "finance".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })?;
        let ds = DatasetId(bucket.dataset);

        let user_objects = owner.user_objects_with_threshold(0)?;
        let shield = Arc::new(AgentShieldRuntime::new(
            "agent-worm-test",
            owner.pool().blob(),
            catalog,
        ));
        let wrapped = shield.wrap_objects(user_objects.clone());

        let clean_ledger = b"acct,balance\nA001,100000\n".repeat(128);
        let clean_report = b"{\"quarter\":\"Q4\",\"status\":\"clean\"}\n".repeat(128);
        wrapped.put_object(
            ds,
            "ledger.csv",
            &mut Cursor::new(&clean_ledger),
            ObjectCondition::Missing,
            b"text/csv",
        )?;
        wrapped.put_object(
            ds,
            "report.json",
            &mut Cursor::new(&clean_report),
            ObjectCondition::Missing,
            b"application/json",
        )?;

        let branches = BranchStore::new(owner.raw_store());
        let branch_id = BranchId::parse("exp/protected")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("finance".into()),
            as_of: None,
        })?;

        let pre_gen = owner.raw_store().snapshot()?.generation();
        let handler: Arc<dyn StateStore> = Arc::new(ShieldStateHandler::new(shield));
        let token = "worm-test-token-0123456789abcdef0123456789abcdef";
        let srv = start_multiplex(
            ServerConfig::loopback(0, token),
            MultiplexServices::default()
                .with_state(StateServices::new().with_namespace(SHIELD_STATE_NS, handler)),
        )?;
        let client =
            StateClient::with_config(ClientConfig::new(srv.address(), token), SHIELD_STATE_NS)?;

        // 1. Seal active WORM snapshot via __gamja_shield over RPC.
        let seal_req = SealWormRequest {
            lock_id: Some("worm-finance-1".into()),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-pre-attack".into(),
                branch_id: Some("exp/protected".into()),
                base_generation: pre_gen,
                principal_id: "user:mallory".into(),
                reason: "ransomware suspected".into(),
            },
            retain_secs: 86_400,
            sealed_at_ms: None,
            retain_until_ms: None,
            sealed_by: Some("controller".into()),
        };
        client.save(WORM_SEAL_KEY, &serde_json::to_vec(&seal_req).unwrap())?;

        // Duplicate seal must fail closed with Conflict.
        assert!(matches!(
            client.save(WORM_SEAL_KEY, &serde_json::to_vec(&seal_req).unwrap()),
            Err(Error::Conflict(_))
        ));

        // Real WormLockStore pin must block branch deletion and pin GC live receipts/generation.
        let snap = owner.raw_store().snapshot()?;
        assert!(is_branch_worm_locked(&snap, "exp/protected")?);
        assert_eq!(max_worm_pin_generation(&snap)?, Some(pre_gen));
        let mut pinned_count = 0usize;
        visit_worm_live_receipts(&snap, &mut |_| {
            pinned_count += 1;
            Ok(())
        })?;
        assert!(pinned_count >= 2, "expected WORM-pinned blob receipts");
        assert!(matches!(
            branches.delete_branch(&DeleteBranchReq {
                branch_id: branch_id.clone()
            }),
            Err(Error::Unauthorized)
        ));

        // 2. Overwrite objects with ransomware garbage bytes.
        let encrypted = vec![0xDEu8; clean_ledger.len()];
        wrapped.put_object(
            ds,
            "ledger.csv",
            &mut Cursor::new(&encrypted),
            ObjectCondition::Any,
            b"encrypted",
        )?;
        wrapped.put_object(
            ds,
            "report.json",
            &mut Cursor::new(&encrypted),
            ObjectCondition::Any,
            b"encrypted",
        )?;
        let mut overwritten = Vec::new();
        let head = user_objects.head_object(ds, "ledger.csv")?;
        user_objects.get_range(&head, 0, head.size, &mut overwritten)?;
        assert_eq!(overwritten, encrypted);

        // 3. Early delete before retain_until_ms must fail closed with Unauthorized.
        assert!(matches!(
            client.remove(&format!("{WORM_DELETE_PREFIX}worm-finance-1")),
            Err(Error::Unauthorized)
        ));

        // 4. Restore via __gamja_shield must verify checksums and recover original bytes.
        let restore_req = RestoreWormRequest {
            lock_id: "worm-finance-1".into(),
            target_scope: Some("bucket:finance".into()),
            target_generation: Some(pre_gen),
            reason: Some("incident recovery".into()),
        };
        client.save(WORM_RESTORE_KEY, &serde_json::to_vec(&restore_req).unwrap())?;

        for (key, expected) in [
            ("ledger.csv", &clean_ledger),
            ("report.json", &clean_report),
        ] {
            let info = user_objects.head_object(ds, key)?;
            let mut got = Vec::new();
            user_objects.get_range(&info, 0, info.size, &mut got)?;
            assert_eq!(&got, expected, "restored bytes mismatch for {key}");
        }

        // 5. Tampering with a stored WORM block must fail restore with Corruption.
        let blk_prefix = b"\x82worm_blk/worm-finance-1\0";
        let page = owner
            .raw_store()
            .snapshot()?
            .scan_prefix(blk_prefix, None, 1)?;
        let (blk_key, mut blk_val) = page.entries.first().cloned().expect("worm block");
        blk_val[0] ^= 0xFF;
        owner
            .raw_store()
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                tx.put(&blk_key, &blk_val)
            })?;
        assert!(matches!(
            client.save(WORM_RESTORE_KEY, &serde_json::to_vec(&restore_req).unwrap()),
            Err(Error::Corruption(_))
        ));

        // 6. Expired WORM lock deletes cleanly, missing lock returns NotFound.
        let expired_req = SealWormRequest {
            lock_id: Some("worm-expired-1".into()),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-old".into(),
                branch_id: None,
                base_generation: pre_gen,
                principal_id: "user:eve".into(),
                reason: "expired test".into(),
            },
            retain_secs: 10,
            sealed_at_ms: Some(1_000),
            retain_until_ms: Some(2_000),
            sealed_by: Some("controller".into()),
        };
        client.save(WORM_SEAL_KEY, &serde_json::to_vec(&expired_req).unwrap())?;
        client.remove(&format!("{WORM_DELETE_PREFIX}worm-expired-1"))?;
        assert!(matches!(
            client.remove(&format!("{WORM_DELETE_PREFIX}worm-expired-1")),
            Err(Error::NotFound)
        ));

        srv.shutdown()?;
        Ok(())
    }
}
