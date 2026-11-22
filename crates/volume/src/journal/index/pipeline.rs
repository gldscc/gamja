//! The pipeline layout uses the same bounded live index and checkpoint references.
use super::super::{Cursor, pipeline::PipelineCheckpoints};
use super::{
    Extent, Live, PAGE_BYTES, PREFIX, PUT, Result, SLOTS, corrupt, decode, encode_pair, live,
};
use crate::budget::WriteCost;
use crate::journal::{PipelineReuseStatus, PipelineShard, PublishedRecord};
use crate::transaction::Kind;
use crate::tree::Mutation;
use crate::{Error, Limits, Store, Transaction};
use model::io::PairApproval;
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::Path,
    sync::Arc,
    time::Duration,
};

mod reuse;
use reuse::PipelinePreparedReuse;
pub use reuse::{PipelineReuseScan, PipelineReuseWindow};
#[cfg(test)]
mod updates;

const CHECKPOINT_REFERENCE_BYTES: usize =
    PipelinePageIndex::key_overhead() + live::KEY_BYTES + Extent::ENCODED_BYTES;

struct CheckpointReference {
    key: [u8; PREFIX.len() + 16 + live::KEY_BYTES],
    key_len: usize,
    extent: Option<[u8; Extent::ENCODED_BYTES]>,
}

impl CheckpointReference {
    fn mutation(&self) -> Mutation<'_> {
        Mutation {
            key: &self.key[..self.key_len],
            value: self.extent.as_ref().map(|extent| extent.as_slice()),
        }
    }
}

pub struct PipelineCheckpointPlan {
    checkpoints: Arc<PipelineCheckpoints>,
    start: Cursor,
    cut: Cursor,
    references: Vec<CheckpointReference>,
    _memory: crate::budget::MemoryLease,
}

impl PipelineCheckpointPlan {
    /// Persist an admitted prefix without holding the request or live index guard.
    pub fn commit(self) -> Result<usize> {
        self.checkpoints.checkpoint_background(
            self.start,
            self.cut,
            self.references.iter().map(CheckpointReference::mutation),
        )
    }
}

pub struct PipelinePageIndex {
    store: Arc<Store>,
    journal: PipelineShard,
    live: Live,
    prefix: [u8; PREFIX.len() + 16],
    checkpoint_batch: usize,
    reuse_window: Option<Arc<PipelineReuseWindow>>,
    prepared_reuse: Option<PipelinePreparedReuse>,
    reuse_status: PipelineReuseStatus,
}

impl PipelinePageIndex {
    pub fn new(journal: PipelineShard) -> Result<Self> {
        let checkpoint_batch = Self::required_checkpoint_capacity(&journal)?;
        let cut = journal.checkpointed_sequence();
        let mut live = Live::empty(journal.store(), cut)?;
        journal.visit_pending(|record| live.install(record, cut))?;
        Ok(Self::from_projection(journal, live, checkpoint_batch))
    }

    pub fn open(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        let mut projection = None;
        let mut install_error = None;
        let journal =
            PipelineShard::open_with_pending(directory, store, shard, |store, cut, record| {
                if install_error.is_none()
                    && let Ok(live) = projection.get_or_insert_with(|| Live::empty(store, cut))
                {
                    // Finish raw verification before reporting a projection error.
                    install_error = live.install(record, cut).err();
                }
            })?;
        let checkpoint_batch = Self::required_checkpoint_capacity(&journal)?;
        let live = projection
            .unwrap_or_else(|| Live::empty(journal.store(), journal.checkpointed_sequence()))?;
        journal.healthy()?;
        let _view = journal.store().admit(Kind::View)?;
        if let Some(error) = install_error {
            return Err(error);
        }
        Ok(Self::from_projection(journal, live, checkpoint_batch))
    }

    fn required_checkpoint_capacity(journal: &PipelineShard) -> Result<usize> {
        let limits = journal.store().limits();
        let batch = Self::checkpoint_capacity(limits, journal.payload_pages_per_approval());
        if batch == 0 {
            return Err(Error::InvalidArgument(
                "Store budget cannot checkpoint a pipeline page",
            ));
        }
        Ok(batch)
    }

    fn from_projection(journal: PipelineShard, live: Live, checkpoint_batch: usize) -> Self {
        let store = journal.store().clone();
        let mut prefix = [0; PREFIX.len() + 16];
        prefix[..PREFIX.len()].copy_from_slice(PREFIX);
        prefix[PREFIX.len()..].copy_from_slice(&journal.incarnation());
        Self {
            store,
            journal,
            live,
            prefix,
            checkpoint_batch,
            reuse_window: None,
            prepared_reuse: None,
            reuse_status: PipelineReuseStatus::default(),
        }
    }

    pub const fn key_overhead() -> usize {
        PREFIX.len() + 16
    }

    pub fn supports_grouped_checkpoints(limits: &Limits) -> bool {
        Self::checkpoint_capacity(limits, PipelineShard::max_payload_pages(true)) != 0
    }

    pub fn uses_grouped_approvals(&self) -> bool {
        self.journal.grouped()
    }

    pub fn background_checkpoint_due(&self) -> bool {
        self.journal.grouped()
            && self.journal.pending_approvals()
                >= self.checkpoint_batch.saturating_sub(4).max(1) as u64
    }

    pub fn prepare_background_checkpoint(&self) -> Result<Option<PipelineCheckpointPlan>> {
        if !self.background_checkpoint_due() {
            return Ok(None);
        }
        self.healthy()?;
        let checkpoints = self.journal.checkpoints();
        let (start, cut) = self.journal.checkpoint_frontiers()?;
        let pending = cut.sequence - start.sequence;
        if pending == 0 || pending > self.checkpoint_batch as u64 {
            return Ok(None);
        }
        if !self.live.covers(start.sequence, cut.sequence) {
            return Err(corrupt("live pipeline index does not cover checkpoint"));
        }
        let (references, memory) = self.checkpoint_references(start.sequence)?;
        Ok(Some(PipelineCheckpointPlan {
            checkpoints,
            start,
            cut,
            references,
            _memory: memory,
        }))
    }

    fn checkpoint_capacity(limits: &Limits, edits: usize) -> usize {
        // The writer accounts for both reading and writing the checkpoint cursor.
        let cursor = PipelineShard::CHECKPOINT_COST;
        (limits
            .max_write_operations
            .saturating_sub(cursor.operations)
            / edits)
            .min(
                limits.max_write_bytes.saturating_sub(cursor.bytes)
                    / (edits * CHECKPOINT_REFERENCE_BYTES),
            )
            .min(SLOTS as usize)
    }

    pub fn healthy(&self) -> Result<()> {
        self.journal.healthy()
    }

    pub fn reuse_count(&self) -> u64 {
        self.journal.reuse_count()
    }

    pub fn reuse_status(&self) -> PipelineReuseStatus {
        PipelineReuseStatus {
            cycles: self.reuse_count(),
            retired_through: self.journal.reuse_cut(),
            ..self.reuse_status
        }
    }

    fn key(&self, key: &[u8]) -> Result<([u8; PREFIX.len() + 16 + live::KEY_BYTES], usize)> {
        Self::checked_scoped(&self.prefix, key)
    }

    fn checked_scoped(
        prefix: &[u8; PREFIX.len() + 16],
        key: &[u8],
    ) -> Result<([u8; PREFIX.len() + 16 + live::KEY_BYTES], usize)> {
        Self::validate_live_key(key)?;
        Ok(Self::scoped(prefix, key))
    }

    fn scoped(
        prefix: &[u8; PREFIX.len() + 16],
        key: &[u8],
    ) -> ([u8; PREFIX.len() + 16 + live::KEY_BYTES], usize) {
        let mut bytes = [0; PREFIX.len() + 16 + live::KEY_BYTES];
        let end = prefix.len() + key.len();
        bytes[..prefix.len()].copy_from_slice(prefix);
        bytes[prefix.len()..end].copy_from_slice(key);
        (bytes, end)
    }

    pub fn read_page(&self, key: &[u8], output: &mut [u8; PAGE_BYTES]) -> Result<()> {
        self.healthy()?;
        let (scoped, end) = self.key(key)?;
        if let Some(hit) = self.live.get(key) {
            return match hit {
                Some(extent) => self.journal.read_payload(extent, output),
                None => {
                    output.fill(0);
                    Ok(())
                }
            };
        }
        match self.store.get(&scoped[..end])? {
            Some(raw) if raw.len() == PAGE_BYTES => output.copy_from_slice(&raw),
            Some(raw) => self.journal.read_payload(Extent::decode(&raw)?, output)?,
            None => output.fill(0),
        }
        Ok(())
    }

    /// The caller must prevent journal writes and reuse while consuming this export.
    pub fn checkpointed_pages(&self, scope: &[u8]) -> Result<super::CheckpointedPages> {
        self.healthy()?;
        if self.journal.pending_approvals() != 0 {
            return Err(Error::Conflict(
                "page export requires a checkpointed pipeline".into(),
            ));
        }
        super::CheckpointedPages::open(&self.store, &self.prefix, scope)
    }

    pub fn read_checkpointed_page(
        &self,
        row: &crate::Row,
        out: &mut [u8; PAGE_BYTES],
    ) -> Result<()> {
        super::pages::read_page(row.value(), out, |extent, out| {
            self.journal.read_payload(extent, out)
        })
    }

    /// False leaves a two-sector request untouched at the physical wrap boundary.
    pub fn reserve_approvals(&mut self, count: u64) -> Result<bool> {
        if !(1..=2).contains(&count) {
            return Err(Error::InvalidArgument(
                "pipeline reserves one or two approvals",
            ));
        }
        if !self.journal.can_stage(1)? {
            self.reuse_cycle()?;
        }
        if !self.journal.can_stage(count)? {
            return Ok(false);
        }
        while self.journal.pending_approvals() + count > SLOTS {
            self.checkpoint_window(count)?;
        }
        Ok(true)
    }

    pub fn stage(&mut self, key: &[u8], page: &[u8; PAGE_BYTES]) -> Result<()> {
        let (mutation, end) = Self::mutation(key)?;
        self.journal.stage(page, &mutation[..end])
    }

    fn advance(&mut self, key: &[u8], page: &[u8; PAGE_BYTES]) -> Result<()> {
        let (mutation, end) = Self::mutation(key)?;
        let record = self.journal.advance(page, &mutation[..end])?;
        self.install(record)
    }

    pub fn finish(&mut self) -> Result<()> {
        let record = self.journal.finish()?;
        self.install(record)
    }

    /// Run the first ACK callback after its approval is durable and live. A
    /// grouped journal approves both pages before the callback. A sequential
    /// journal may still fail to approve the second page after the callback.
    /// Declines both edits at the physical wrap boundary.
    pub fn approve_pair(
        &mut self,
        entries: [(&[u8], &[u8; PAGE_BYTES]); 2],
        first_approved: impl FnOnce(),
    ) -> Result<PairApproval> {
        if self.journal.grouped() {
            self.reserve_approvals(1)?;
            self.put_pair(entries)?;
            first_approved();
            return Ok(PairApproval::BothApproved);
        }
        if !self.reserve_approvals(2)? {
            return Ok(PairApproval::Declined);
        }
        let [(first_key, first), (second_key, second)] = entries;
        self.stage(first_key, first)?;
        self.advance(second_key, second)
            .inspect_err(|_| self.cancel())?;
        if let Err(panic) = catch_unwind(AssertUnwindSafe(first_approved)) {
            self.cancel();
            resume_unwind(panic);
        }
        Ok(match self.finish() {
            Ok(()) => PairApproval::BothApproved,
            Err(second_error) => {
                self.cancel();
                PairApproval::FirstApproved { second_error }
            }
        })
    }

    fn put_pair(&mut self, entries: [(&[u8], &[u8; PAGE_BYTES]); 2]) -> Result<()> {
        for (key, _) in entries {
            Self::validate_live_key(key)?;
        }
        let [(first_key, first), (second_key, second)] = entries;
        let (mutation, _memory) =
            encode_pair(&self.store, [(first_key, first), (second_key, second)])?;
        let record = self.journal.publish_group([first, second], &mutation)?;
        self.install(record)
    }

    pub fn cancel(&mut self) {
        self.journal.cancel();
    }

    fn mutation(key: &[u8]) -> Result<([u8; 1 + live::KEY_BYTES], usize)> {
        Self::validate_live_key(key)?;
        let mut mutation = [0; 1 + live::KEY_BYTES];
        mutation[0] = PUT;
        mutation[1..1 + key.len()].copy_from_slice(key);
        Ok((mutation, 1 + key.len()))
    }

    fn validate_live_key(key: &[u8]) -> Result<()> {
        super::validate_key(key)?;
        if key.len() > live::KEY_BYTES {
            return Err(Error::InvalidArgument(
                "pipeline key exceeds live index bound",
            ));
        }
        Ok(())
    }

    fn install(&mut self, record: PublishedRecord) -> Result<()> {
        if let Err(error) = self.journal.healthy() {
            self.journal.fence();
            return Err(error);
        }
        if let Err(error) = self
            .live
            .install(&record, self.journal.checkpointed_sequence())
        {
            self.journal.fence();
            return Err(Error::OutcomeUnknown(format!(
                "durable pipeline approval needs replay: {error}"
            )));
        }
        Ok(())
    }

    fn checkpoint_window(&mut self, needed: u64) -> Result<usize> {
        let checkpoints = self.journal.checkpoints();
        let _turn = checkpoints.lock()?;
        if self.journal.pending_approvals() + needed <= SLOTS {
            return Ok(0);
        }
        self.checkpoint_observed("window", needed)
    }

    fn checkpoint_observed(&mut self, cause: &str, needed: u64) -> Result<usize> {
        if !self.journal.grouped()
            || self.journal.pending_approvals() == 0
            || !model::io::trace::joint_cow_probe_enabled()
        {
            return self.checkpoint();
        }
        let due_ns = model::io::trace::monotonic_ns();
        let start = self.journal.checkpointed_sequence();
        let pending = self.journal.pending_approvals();
        let result = self.checkpoint();
        let done_ns = model::io::trace::monotonic_ns();
        eprintln!(
            "block_pipeline_checkpoint pid={} pool={:032x} incarnation={:032x} cause={cause} start={start} end={} pending={pending} needed={needed} due_ns={due_ns} done_ns={done_ns} ok={}",
            std::process::id(),
            u128::from_be_bytes(self.store.id()),
            u128::from_be_bytes(self.journal.incarnation()),
            self.journal.checkpointed_sequence(),
            u8::from(result.is_ok()),
        );
        result
    }

    fn checkpoint(&mut self) -> Result<usize> {
        let prefix = &self.prefix;
        let pending = self.journal.pending_approvals();
        if pending <= self.checkpoint_batch as u64 {
            return self.checkpoint_live(pending);
        }
        let count = self
            .journal
            .checkpoint_records(self.checkpoint_batch, |tx, record| {
                for (key, extent) in decode(record)?.into_iter().flatten() {
                    if key.len() > live::KEY_BYTES {
                        return Err(corrupt("pipeline checkpoint key exceeds bound"));
                    }
                    Self::write_reference(prefix, tx, key, extent)?;
                }
                Ok(())
            })?;
        self.live.prune(self.journal.checkpointed_sequence());
        Ok(count)
    }

    fn checkpoint_live(&mut self, pending: u64) -> Result<usize> {
        let cut = self.checked_live_cut(pending)?;
        if pending == 0 {
            self.live.prune(cut);
            return Ok(0);
        }
        let (references, _lease) = match self.checkpoint_references(cut) {
            Ok(reserved) => reserved,
            Err(Error::ResourceExhausted(_)) => {
                return self
                    .checkpoint_latest(pending, false, |_| Ok(()))
                    .map(|count| count.unwrap_or(0));
            }
            Err(error) => return Err(error),
        };
        let count = self
            .journal
            .checkpoint_sorted(references.iter().map(CheckpointReference::mutation))?;
        self.live.prune(self.journal.checkpointed_sequence());
        Ok(count)
    }

    fn checkpoint_references(
        &self,
        cut: u64,
    ) -> Result<(Vec<CheckpointReference>, crate::budget::MemoryLease)> {
        let count = self.live.latest_after(cut).count();
        let mut references = Vec::new();
        let lease = self
            .store
            .reserve_memory(count * size_of::<CheckpointReference>())?;
        references
            .try_reserve_exact(count)
            .map_err(|_| crate::budget::exhausted())?;
        for (key, extent) in self.live.latest_after(cut) {
            let (key, key_len) = Self::scoped(&self.prefix, key.as_slice());
            references.push(CheckpointReference {
                key,
                key_len,
                extent: extent.map(Extent::encode),
            });
        }
        Ok((references, lease))
    }

    fn checked_live_cut(&self, pending: u64) -> Result<u64> {
        let cut = self.journal.checkpointed_sequence();
        if !self.live.covers(cut, cut + pending) {
            return Err(corrupt("live pipeline index does not cover checkpoint"));
        }
        Ok(cut)
    }

    fn checkpoint_latest(
        &mut self,
        pending: u64,
        allow_budget_decline: bool,
        apply: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<Option<usize>> {
        let cut = self.checked_live_cut(pending)?;
        let live = &self.live;
        let prefix = &self.prefix;
        let count = self.journal.checkpoint_with(
            self.checkpoint_batch,
            allow_budget_decline,
            |_, tx, _| {
                for (key, extent) in live.latest_after(cut) {
                    Self::write_reference(prefix, tx, key.as_slice(), extent)?;
                }
                apply(tx)
            },
        )?;
        if count.is_some() {
            self.live.prune(self.journal.checkpointed_sequence());
        }
        Ok(count)
    }

    fn write_reference(
        prefix: &[u8; PREFIX.len() + 16],
        tx: &mut crate::Transaction<'_>,
        key: &[u8],
        extent: Option<Extent>,
    ) -> Result<()> {
        let (scoped, end) = Self::scoped(prefix, key);
        match extent {
            Some(extent) => tx.put(&scoped[..end], &extent.encode()),
            None => tx.delete(&scoped[..end]),
        }
    }

    /// `cost` bounds the requested edits. `apply` only stages transaction-local edits
    /// and can run again if the fused transaction rolls back before publication.
    pub fn update_pages(
        &mut self,
        cost: WriteCost,
        apply: impl Fn(&mut super::PageWrite<'_>) -> Result<()>,
    ) -> Result<()> {
        let checkpoints = self.journal.checkpoints();
        let _turn = checkpoints.lock()?;
        let prefix = self.prefix;
        let apply = |tx: &mut Transaction<'_>| {
            apply(&mut |key, page| {
                let (scoped, end) = Self::checked_scoped(&prefix, key)?;
                match page {
                    Some(page) => tx.put(&scoped[..end], page),
                    None => tx.delete(&scoped[..end]),
                }
            })
        };
        while self.journal.pending_approvals() > self.checkpoint_batch as u64 {
            self.checkpoint()?;
        }
        let pending = self.journal.pending_approvals();
        let references = pending as usize * self.journal.payload_pages_per_approval();
        let fused_cost = cost
            + PipelineShard::CHECKPOINT_COST
            + WriteCost {
                operations: references,
                bytes: references * CHECKPOINT_REFERENCE_BYTES,
            };
        if pending != 0
            && fused_cost.fits(self.store.limits().write_limit())
            && self.checkpoint_latest(pending, true, &apply)?.is_some()
        {
            return Ok(());
        }
        self.checkpoint()?;
        self.store.transaction_wait(Duration::from_secs(2), apply)
    }
}
