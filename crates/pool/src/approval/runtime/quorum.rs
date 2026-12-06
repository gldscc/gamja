use super::{Action, QuorumMode, Runtime};
use crate::approval::{Footprint, Resource};
use bytes::Bytes;
use contracts::replication::{SegmentId, StripeManifest};
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};

impl Runtime {
    pub(super) fn quorum_mode(&self) -> Result<QuorumMode> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.quorum
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))
    }

    /// Place this runtime in Tier 1 Follower mode so local client mutations fail closed
    /// while replicated batches from the Primary are still appended and committed.
    pub fn set_follower_mode(&self) {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return;
        };
        *guard = QuorumMode::Follower;
    }

    /// Atomically demote an active Primary runtime to Follower mode, returning the detached
    /// [`replication::QuorumCoordinator`] if one was attached.
    pub fn demote_to_follower(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Follower) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    /// Attach a Tier 1 Primary [`replication::QuorumCoordinator`] to this live runtime.
    pub fn attach_quorum(&self, coordinator: Arc<replication::QuorumCoordinator>) -> Result<()> {
        self.require_healthy()?;
        let mut guard = self
            .quorum
            .write()
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))?;
        if matches!(*guard, QuorumMode::Primary(_)) {
            return Err(Error::Conflict(
                "Tier 1 quorum coordinator is already attached".into(),
            ));
        }
        *guard = QuorumMode::Primary(coordinator);
        Ok(())
    }

    /// Atomically install or hot-swap the active Tier 1 Primary [`replication::QuorumCoordinator`]
    /// during live promotion/failover, returning any previously attached coordinator for cleanup.
    pub fn replace_quorum(
        &self,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Option<Arc<replication::QuorumCoordinator>> {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Primary(coordinator)) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    /// Builder-style variant of [`Self::attach_quorum`].
    pub fn with_quorum(
        self: Arc<Self>,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Result<Arc<Self>> {
        self.attach_quorum(coordinator)?;
        Ok(self)
    }

    /// Return the attached Tier 1 Primary coordinator, or `None` in standalone / follower mode.
    pub fn quorum(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => Some(coord),
            Ok(QuorumMode::Standalone | QuorumMode::Follower) | Err(_) => None,
        }
    }

    /// Whether this runtime is currently fenced as a Tier 1 Follower.
    pub fn is_follower(&self) -> bool {
        matches!(self.quorum_mode(), Ok(QuorumMode::Follower))
    }

    /// Verify this runtime is healthy and holds write authority (Standalone or active Primary).
    pub fn require_writable(&self) -> Result<()> {
        self.require_healthy()?;
        match self.quorum_mode()? {
            QuorumMode::Standalone => Ok(()),
            QuorumMode::Follower => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            QuorumMode::Primary(coord) => {
                let _ = coord.begin_batch()?;
                Ok(())
            }
        }
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at the current `last_order`.
    /// Zero overhead (`Ok(())`) when quorum replication is not attached.
    pub fn read_fence(&self) -> Result<()> {
        self.read_fence_at(self.last_order())
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at `order`.
    pub fn read_fence_at(&self, order: u64) -> Result<()> {
        self.require_healthy()?;
        if let QuorumMode::Primary(coord) = self.quorum_mode()? {
            coord.read_fence(order)?;
        }
        Ok(())
    }

    /// Atomically commit a Tier 2 [`StripeManifest`] with CAS guard on `expected_epoch`.
    ///
    /// When Tier 1 Quorum replication is attached, commits through the replicated `b"RPL1"`
    /// approval path so all quorum replicas receive and persist the manifest; in standalone
    /// mode, commits directly to `Store` metadata.
    pub fn commit_stripe_manifest(
        &self,
        manifest: StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        self.require_writable()?;
        manifest.validate()?;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return replication::ReplState::new(self.bound.pool.store.clone())
                .put_stripe_manifest_cas(&manifest, expected_epoch);
        }
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::StripeManifest(manifest.segment.0),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, 0)?;
        pending
            .submit(
                Action::StripeManifest(Box::new(manifest), expected_epoch),
                0,
            )?
            .blocking_wait()
    }

    pub fn get_stripe_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        self.require_healthy()?;
        self.bound.shared.manifests.get(segment)
    }

    pub fn list_stripe_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        self.require_healthy()?;
        self.bound.shared.manifests.list(after, limit)
    }

    pub fn count_stripe_manifests(&self) -> Result<u64> {
        self.require_healthy()?;
        self.bound.shared.manifests.count()
    }

    /// Atomically delete a Tier 2 [`StripeManifest`] with optional CAS `expected_epoch`.
    ///
    /// Routes through Tier 1 Quorum `b"RPL1"` approval when quorum replication is attached so
    /// all quorum followers drop the retired manifest deterministically.
    pub fn delete_stripe_manifest(
        &self,
        segment: SegmentId,
        expected_epoch: Option<u64>,
    ) -> Result<bool> {
        self.require_writable()?;
        segment.validate()?;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return replication::ReplState::new(self.bound.pool.store.clone())
                .delete_stripe_manifest(segment, expected_epoch);
        }
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::StripeManifest(segment.0),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, 0)?;
        match pending
            .submit(Action::DeleteStripeManifest(segment, expected_epoch), 0)?
            .blocking_wait()
        {
            Ok(()) => Ok(true),
            Err(Error::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Atomically commit a `TKV1` raw-KV table/vector mutation batch (`\x82tbl/` namespace only).
    ///
    /// In `QuorumMode::Standalone`, applies directly inside `pool.store.transaction_wait`.
    /// In `QuorumMode::Primary`, routes through Tier 1 `ApprovalJournal` (`GJA2`) + 3-copy quorum
    /// replication before projecting onto `pool.store`.
    pub fn commit_table_kv_batch(&self, table_id: u64, encoded_ops: Bytes) -> Result<()> {
        self.require_writable()?;
        let ops = crate::approval::table_kv::decode_tkv1(&self.bound.pool.store, &encoded_ops)?;
        if ops.is_empty() {
            return Ok(());
        }
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return crate::approval::table_kv::apply_ops_to_store(&self.bound.pool.store, &ops);
        }
        drop(ops);
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::TableKv(table_id),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, encoded_ops.len())?;
        pending
            .submit(Action::TableKvBatch(table_id, encoded_ops), 0)?
            .blocking_wait()
    }
}

impl replication::ApprovalApplyPort for Runtime {
    fn last_order(&self) -> u64 {
        Runtime::last_order(self)
    }

    fn last_term(&self) -> u64 {
        Runtime::last_term(self)
    }

    fn projected_order(&self) -> u64 {
        Runtime::projected_order(self)
    }

    fn append_replicated_batch(
        &self,
        records: &[volume::journal::approval::ReplicatedRecord<'_>],
    ) -> Result<usize> {
        Runtime::append_replicated_batch(self, records)
    }

    fn append_barrier(&self, term: u64) -> Result<u64> {
        Runtime::append_leadership_barrier(self, term)
    }

    fn project_through(&self, order: u64) -> Result<u64> {
        Runtime::project_through(self, order)
    }

    fn truncate_after(&self, order: u64) -> Result<()> {
        Runtime::truncate_replicated_after(self, order)
    }

    fn read_log(
        &self,
        after_order: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<Vec<volume::journal::approval::LogEntry>> {
        Runtime::read_replicated_log(
            self,
            after_order,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        Runtime::replicated_term_at(self, order)
    }

    fn checkpoint_batch_limit(&self) -> usize {
        Runtime::checkpoint_batch_limit(self)
    }

    fn checkpoint(&self, maximum: usize) -> Result<usize> {
        Runtime::checkpoint(self, maximum)
    }

    fn notify_checkpoint_if_needed(&self) {
        Runtime::notify_checkpoint_if_needed(self);
    }
}

impl replication::ManifestStore for Runtime {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        self.get_stripe_manifest(segment)
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        self.list_stripe_manifests(after, limit)
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        self.commit_stripe_manifest(manifest.clone(), expected_epoch)
    }

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        self.delete_stripe_manifest(segment, expected_epoch)
    }

    fn count_manifests(&self) -> Result<u64> {
        self.count_stripe_manifests()
    }
}
