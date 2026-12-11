//! Crash-safe embedded `RingLane::MetaWal` (`Magic::SlabMetaWal`) for [`StripeDir`] and
//! [`CasIndex`] recovery, single-`sync_data()` atomic batch commits, unified WAL/CAS publication
//! boundary, and automatic `> 50%` high-watermark checkpointing into `volume::Store`.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    wal_codec::{
        OP_CHECKPOINT_STRIPE, OP_RELEASE, OP_RELOCATED, OP_RETIRE_SLAB, OP_STRIPE,
        WAL_HEADER_BYTES, checked_op_count, encode_commit_live, encode_complete_delete_slab,
        encode_frame_with, encode_idempotent_releases_frame, encode_len_ptr,
        encode_pending_delete_slab, encode_pin, encode_ptr_op, encode_stripe_record,
    },
    wal_replay::{build_ring_snapshot, persist_store_checkpoint, replay_ring_and_checkpoint},
    writer::{StripeDir, StripeRecord},
};
#[cfg(test)]
use super::{
    format::{ErasureProfile, StripeHeader},
    wal_codec::{WalFrame, WalOp},
    wal_replay::MetaCheckpointHead,
};
#[cfg(test)]
use contracts::slab::ShardLoc;
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId, SlabLoc};
#[cfg(test)]
use model::ChunkId;
use model::{
    Error, ErrorKind, Result,
    binary::{BLAKE3_TRAILER_LEN, BinaryWriter},
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{Store, block_container::RingWal};

pub(super) type PinHitsOutcome = (Vec<(usize, ExtentPtr, u64)>, Vec<usize>);

struct MetaWalState {
    ring: Arc<RingWal>,
    last_seq: u64,
    logged_slabs: HashSet<SlabId>,
    ckpt_chunks: u32,
}

pub(super) struct MetaWal {
    state: Mutex<MetaWalState>,
    fenced: AtomicBool,
}

impl MetaWal {
    pub(super) fn open_and_replay_ring(
        ring: Arc<RingWal>,
        volume_store: Option<&Store>,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
    ) -> Result<(Self, u64)> {
        let outcome =
            replay_ring_and_checkpoint(&ring, volume_store, directory, cas, pending_deletes)?;
        Ok((
            Self {
                state: Mutex::new(MetaWalState {
                    ring,
                    last_seq: outcome.last_seq,
                    logged_slabs: outcome.logged_slabs,
                    ckpt_chunks: outcome.ckpt_chunks,
                }),
                fenced: AtomicBool::new(false),
            },
            outcome.max_slab_id,
        ))
    }

    pub(super) fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    fn ensure_not_fenced(&self) -> Result<()> {
        if self.is_fenced() {
            return Err(Error::OutcomeUnknown(
                "MetaWal fenced after ambiguous publication failure; reopen required".into(),
            ));
        }
        Ok(())
    }

    fn write_and_sync(&self, st: &mut MetaWalState, buf: &[u8]) -> Result<()> {
        self.ensure_not_fenced()?;
        let payload = &buf[WAL_HEADER_BYTES..buf.len() - BLAKE3_TRAILER_LEN];
        match st.ring.append_frame(payload) {
            Ok(seq) => {
                st.last_seq = seq;
                Ok(())
            }
            Err(err) => {
                if !matches!(
                    err.kind(),
                    ErrorKind::Conflict | ErrorKind::InvalidArgument | ErrorKind::ResourceExhausted
                ) {
                    self.fenced.store(true, Ordering::Release);
                }
                Err(err)
            }
        }
    }

    pub(super) fn used_bytes(&self) -> u64 {
        self.state.lock().ring.used_bytes()
    }

    pub(super) fn capacity_bytes(&self) -> u64 {
        self.state.lock().ring.data_capacity()
    }

    pub(super) fn checkpoint_seq(&self) -> u64 {
        self.state.lock().ring.checkpoint_seq()
    }

    pub(super) fn logged_slab_count(&self) -> usize {
        self.state.lock().logged_slabs.len()
    }

    /// Atomically stage, durably log to MetaWal, and publish committed stripes (into `StripeDir`
    /// and `CasIndex`) + dedup pins under `wal.state`.
    ///
    /// Staging and WAL append run **before** `publish` mutates live `StripeDir` or `CasIndex`
    /// state, so a staging, encoding, or WAL append failure leaves both `StripeDir` and `CasIndex`
    /// untouched and invisible to subsequent checkpoints. An ambiguous WAL append failure fences
    /// this handle until reopen/recovery.
    pub(super) fn apply_committed_stripes<T, S, P>(&self, stage: S, publish: P) -> Result<()>
    where
        S: FnOnce() -> Result<(
            T,
            Vec<Arc<StripeRecord>>,
            Vec<(ExtentPtr, u64)>,
            Vec<(ContentId, u64)>,
        )>,
        P: FnOnce(T) -> Result<()>,
    {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let (staged, records, committed, pins) = stage()?;
        let count = records.len() + committed.len() + pins.len();
        if count == 0 {
            return Ok(());
        }
        self.encode_and_sync_stripes(&mut st, &records, &committed, &pins)?;
        drop(records);
        if let Err(err) = publish(staged) {
            self.fenced.store(true, Ordering::Release);
            return Err(err);
        }
        Ok(())
    }

    /// Atomically apply CAS pins (and optional multi-target live insertions) and sync their WAL
    /// frame under `wal.state`, rolling back CAS mutations under the same lock on any failure.
    pub(super) fn apply_pins(
        &self,
        cas: &CasIndex,
        ptrs: &[ExtentPtr],
        multi_target: bool,
    ) -> Result<Vec<ExtentPtr>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut out = Vec::with_capacity(ptrs.len());
        let mut wal_commits: Vec<(ExtentPtr, u64)> = Vec::new();
        let mut wal_pins: Vec<(ContentId, u64)> = Vec::new();
        let mut rollback: Vec<ExtentPtr> = Vec::new();

        let res: Result<()> = (|| {
            for ptr in ptrs {
                ptr.validate()?;
                if ptr.codec == Codec::Zero {
                    out.push(*ptr);
                    continue;
                }
                let (pinned, was_inserted) = match cas.pin(ptr.content_id) {
                    Some(existing) => (existing, false),
                    None => {
                        if !multi_target {
                            return Err(Error::NotFound);
                        }
                        (cas.insert_live(*ptr, None, 1)?, true)
                    }
                };
                rollback.push(pinned);
                if pinned.raw_len != ptr.raw_len {
                    return Err(Error::Corruption(
                        "CAS pinned extent raw_len disagrees with request".into(),
                    ));
                }
                if was_inserted {
                    wal_commits.push((pinned, 1));
                } else {
                    wal_pins.push((ptr.content_id, 1));
                }
                out.push(pinned);
            }
            let total = wal_commits.len() + wal_pins.len();
            if total > 0 {
                let mut w = BinaryWriter::with_capacity(
                    WAL_HEADER_BYTES + 4 + wal_commits.len() * 88 + wal_pins.len() * 41 + 32,
                );
                let mut dummy_seen = HashSet::new();
                encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
                    w.write_u32_be(checked_op_count(total)?);
                    for &(ptr, refs) in &wal_commits {
                        encode_commit_live(w, &ptr, refs)?;
                    }
                    for &(cid, count) in &wal_pins {
                        encode_pin(w, cid, count);
                    }
                    Ok(())
                })?;
                self.write_and_sync(&mut st, w.as_bytes())?;
            }
            Ok(())
        })();

        if let Err(err) = res {
            if !rollback.is_empty() {
                let _ = cas.release_batch(&rollback);
            }
            return Err(err);
        }
        Ok(out)
    }

    /// Atomically pin a batch of dedup-hit `(ContentId, count)` pairs and sync `OP_PIN` under
    /// `wal.state`. Any entry that vanished concurrently is returned in the second tuple element
    /// while all remaining hits stay pinned and durably logged.
    pub(super) fn apply_pin_hits(
        &self,
        cas: &CasIndex,
        reqs: &[(usize, ContentId, u64)],
    ) -> Result<PinHitsOutcome> {
        if reqs.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut pinned: Vec<(usize, ExtentPtr, u64)> = Vec::with_capacity(reqs.len());
        let mut vanished: Vec<usize> = Vec::new();
        let mut wal_pins: Vec<(ContentId, u64)> = Vec::with_capacity(reqs.len());
        for &(u_idx, cid, count) in reqs {
            if let Some(ptr) = cas.pin_n(cid, count) {
                pinned.push((u_idx, ptr, count));
                wal_pins.push((cid, count));
            } else {
                vanished.push(u_idx);
            }
        }
        if !wal_pins.is_empty() {
            let mut w =
                BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + wal_pins.len() * 41 + 32);
            let mut dummy_seen = HashSet::new();
            let res = encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
                w.write_u32_be(checked_op_count(wal_pins.len())?);
                for &(cid, count) in &wal_pins {
                    encode_pin(w, cid, count);
                }
                Ok(())
            })
            .and_then(|()| self.write_and_sync(&mut st, w.as_bytes()));
            if let Err(err) = res {
                let rollback: Vec<ExtentPtr> = pinned
                    .iter()
                    .flat_map(|&(_, ptr, count)| std::iter::repeat_n(ptr, count as usize))
                    .collect();
                let _ = cas.release_batch(&rollback);
                return Err(err);
            }
        }
        Ok((pinned, vanished))
    }

    /// Atomically sync CAS releases to MetaWal and apply them to `CasIndex` under `wal.state`.
    pub(super) fn apply_releases(&self, cas: &CasIndex, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            ptr.validate()?;
        }
        let live_ptrs: Vec<&ExtentPtr> = ptrs
            .iter()
            .filter(|p| p.codec != Codec::Zero && p.raw_len != 0 && p.content_id != ContentId::ZERO)
            .collect();
        if live_ptrs.is_empty() {
            return Ok(());
        }
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + live_ptrs.len() * 68 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(checked_op_count(live_ptrs.len())?);
            for ptr in &live_ptrs {
                encode_ptr_op(w, OP_RELEASE, ptr)?;
            }
            Ok(())
        })?;
        let mut st = self.state.lock();
        // Sync WAL before mutating CAS so a WAL error leaves CAS untouched for retry.
        self.write_and_sync(&mut st, w.as_bytes())?;
        cas.release_batch(ptrs)
    }

    /// Atomically applies replay-safe idempotent releases under the canonical lock order
    /// (`wal.state` -> `cas.release_tokens`), matching `checkpoint_if_needed` so concurrent
    /// WAL checkpoints and idempotent releases can never deadlock or observe torn state.
    pub(super) fn apply_idempotent_releases(
        &self,
        cas: &CasIndex,
        items: &[([u8; 32], ExtentPtr)],
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock();
        let mut applied = cas.release_tokens.lock();
        let mut batch_seen = HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if !applied.contains(&token) && batch_seen.insert(token) {
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(());
        }
        let frame = encode_idempotent_releases_frame(&to_apply)?;
        // Sync WAL before mutating CAS so a WAL error leaves CAS untouched for retry.
        self.write_and_sync(&mut st, &frame)?;
        let ptrs: Vec<ExtentPtr> = to_apply.iter().map(|(_, p)| *p).collect();
        cas.release_batch(&ptrs)?;
        for (token, _) in to_apply {
            applied.insert(token);
        }
        Ok(())
    }

    /// Atomically persist compacted replacement stripes, CAS relocations, slab retirement, and
    /// pending physical shard deletion in MetaWal **before** updating in-memory state or issuing
    /// any physical shard delete.
    pub(super) fn apply_compaction_commit(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        new_stripes: &[Arc<StripeRecord>],
        relocations: &[(ExtentPtr, ExtentPtr)],
        retired_slab: SlabId,
    ) -> Result<Option<Arc<SlabLoc>>> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let old_loc = directory.locate(retired_slab).map(Arc::new);
        let count = new_stripes.len() + relocations.len() + 1 + usize::from(old_loc.is_some());
        let mut w = BinaryWriter::with_capacity(
            256 + new_stripes.len() * 320 + relocations.len() * 140 + 128,
        );
        let mut newly_seen = HashSet::new();
        encode_frame_with(&mut w, &mut newly_seen, |w, newly_seen| {
            w.write_u32_be(checked_op_count(count)?);
            for rec in new_stripes {
                let slab_id = rec.header.slab_id;
                let include_loc = !st.logged_slabs.contains(&slab_id) && newly_seen.insert(slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            for (old_ptr, new_ptr) in relocations {
                w.write_u8(OP_RELOCATED);
                encode_len_ptr(w, old_ptr)?;
                encode_len_ptr(w, new_ptr)?;
            }
            w.write_u8(OP_RETIRE_SLAB);
            w.write_u64_be(retired_slab.0);
            if let Some(loc) = &old_loc {
                encode_pending_delete_slab(w, loc)?;
            }
            Ok(())
        })?;
        // Durable MetaWal commit happens BEFORE any in-memory publication, retirement, or shard delete.
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.logged_slabs.extend(newly_seen);
        st.logged_slabs.remove(&retired_slab);

        for rec in new_stripes {
            directory.insert_arc(Arc::clone(rec));
            cas.register_slab_bytes(rec.header.slab_id, u64::from(rec.header.payload_bytes));
        }
        for (old_ptr, new_ptr) in relocations {
            cas.commit_relocated(old_ptr, *new_ptr)?;
        }
        let removed_loc = directory.remove_slab(retired_slab).or(old_loc);
        cas.mark_slab_retired(retired_slab);
        if let Some(loc) = &removed_loc {
            pending_deletes.lock().insert(retired_slab, Arc::clone(loc));
        }
        Ok(removed_loc)
    }

    /// Returns `true` iff `MetaWal` is unfenced and `slab_id` has never been published to either
    /// `StripeDir` or `MetaWal` (checked atomically under `wal.state`).
    pub(super) fn can_delete_uncommitted_slab(
        &self,
        directory: &StripeDir,
        slab_id: SlabId,
    ) -> bool {
        let st = self.state.lock();
        !self.is_fenced()
            && directory.locate_arc(slab_id).is_none()
            && !st.logged_slabs.contains(&slab_id)
    }

    /// Durably record an exclusively owned, zero-live abandoned slab in `pending_deletes`
    /// under `wal.state` so physical shard deletion survives crashes and transient delete faults.
    /// Returns `Ok(false)` without queueing if `MetaWal` or `StripeDir` already published the slab.
    pub(super) fn apply_pending_delete_slab(
        &self,
        directory: &StripeDir,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        loc: Arc<SlabLoc>,
    ) -> Result<bool> {
        let slab_id = loc.slab_id;
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 128 + loc.shards.len() * 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            encode_pending_delete_slab(w, &loc)?;
            Ok(())
        })?;
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if directory.locate_arc(slab_id).is_some() || st.logged_slabs.contains(&slab_id) {
            return Ok(false);
        }
        self.write_and_sync(&mut st, w.as_bytes())?;
        pending_deletes.lock().insert(slab_id, loc);
        Ok(true)
    }

    /// Durably mark a pending physical slab shard deletion complete after all shards are unlinked.
    pub(super) fn apply_complete_delete_slab(
        &self,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        slab_id: SlabId,
    ) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 16 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            encode_complete_delete_slab(w, slab_id);
            Ok(())
        })?;
        let mut st = self.state.lock();
        self.write_and_sync(&mut st, w.as_bytes())?;
        pending_deletes.lock().remove(&slab_id);
        Ok(())
    }

    /// Atomically persist healed slab locations/digests/offsets to MetaWal **before** replacing
    /// the live `StripeDir` records under `wal.state`, without inflating CAS bytes.
    pub(super) fn apply_healed_slab(
        &self,
        directory: &StripeDir,
        slab_id: SlabId,
        new_location: Arc<SlabLoc>,
        records: Vec<Arc<StripeRecord>>,
    ) -> Result<bool> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if directory.locate(slab_id).is_none() {
            return Ok(false);
        }
        if !records.is_empty() {
            let mut w = BinaryWriter::with_capacity(256 + records.len() * 320);
            let mut seen = HashSet::with_capacity(1);
            encode_frame_with(&mut w, &mut seen, |w, seen| {
                w.write_u32_be(checked_op_count(records.len())?);
                for rec in &records {
                    let include_loc = seen.insert(rec.header.slab_id);
                    w.write_u8(OP_CHECKPOINT_STRIPE);
                    encode_stripe_record(w, rec, include_loc)?;
                }
                Ok(())
            })?;
            self.write_and_sync(&mut st, w.as_bytes())?;
            st.logged_slabs.extend(seen);
        }
        Ok(directory.replace_slab_records(slab_id, new_location, records))
    }

    /// Atomically persist explicit slab retirement triggered by GC or self-healing under `wal.state`.
    /// The caller (`SlabFabric::retire_slab_for_gc`) has already closed `retired_slab` through the
    /// shared slab write-pin gate, so no in-flight stripe can still publish into it.
    pub(super) fn apply_retire_slab(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        retired_slab: SlabId,
    ) -> Result<Option<Arc<SlabLoc>>> {
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 16 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            w.write_u8(OP_RETIRE_SLAB);
            w.write_u64_be(retired_slab.0);
            Ok(())
        })?;
        let mut st = self.state.lock();
        if directory.locate(retired_slab).is_none() {
            return Ok(None);
        }
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.logged_slabs.remove(&retired_slab);
        let loc = directory.remove_slab(retired_slab);
        cas.mark_slab_retired(retired_slab);
        Ok(loc)
    }

    /// Proactively checkpoint `StripeDir` + `CasIndex` + `pending_deletes` whenever
    /// `RingLane::MetaWal` occupancy exceeds `50%`, advancing the ring tail and compacting
    /// `logged_slabs` to live slabs only.
    pub(super) fn checkpoint_if_needed(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        if st.ring.used_bytes().saturating_mul(2) <= st.ring.data_capacity() {
            return Ok(());
        }
        self.checkpoint_locked(&mut st, directory, cas, pending_deletes, volume_store)
    }

    /// Unconditionally force a checkpoint (used in regression tests to deterministically exercise
    /// store and ring-fallback checkpoint boundaries).
    #[cfg(test)]
    pub(super) fn force_checkpoint(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        self.checkpoint_locked(&mut st, directory, cas, pending_deletes, volume_store)
    }

    fn checkpoint_locked(
        &self,
        st: &mut MetaWalState,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        self.ensure_not_fenced()?;
        let (new_logged_slabs, snap) = build_ring_snapshot(directory, cas, pending_deletes)?;
        if let Some(store) = volume_store {
            match persist_store_checkpoint(store, st.last_seq, snap.as_deref(), st.ckpt_chunks) {
                Ok(new_chunks) => {
                    st.ring.checkpoint(st.last_seq, None)?;
                    st.last_seq = st.ring.last_seq();
                    st.logged_slabs = new_logged_slabs;
                    st.ckpt_chunks = new_chunks;
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::ResourceExhausted => {
                    // Caller may hold a re-entrant CoW transaction on `volume_store`; fall back
                    // cleanly to embedded ring snapshot compaction without blocking or deadlocking.
                }
                Err(err) => return Err(err),
            }
        }
        st.ring.checkpoint(st.last_seq, snap.as_deref())?;
        st.last_seq = st.ring.last_seq();
        st.logged_slabs = new_logged_slabs;
        Ok(())
    }
    fn encode_and_sync_stripes(
        &self,
        st: &mut MetaWalState,
        records: &[Arc<StripeRecord>],
        committed: &[(ExtentPtr, u64)],
        pins: &[(ContentId, u64)],
    ) -> Result<()> {
        let count = records.len() + committed.len() + pins.len();
        let mut w = BinaryWriter::with_capacity(256 + records.len() * 320 + committed.len() * 88);
        let mut newly_seen = HashSet::new();
        encode_frame_with(&mut w, &mut newly_seen, |w, newly_seen| {
            w.write_u32_be(checked_op_count(count)?);
            for rec in records {
                let slab_id = rec.header.slab_id;
                let include_loc = !st.logged_slabs.contains(&slab_id) && newly_seen.insert(slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            for &(ptr, refs) in committed {
                encode_commit_live(w, &ptr, refs)?;
            }
            for &(cid, pin_count) in pins {
                encode_pin(w, cid, pin_count);
            }
            Ok(())
        })?;
        self.write_and_sync(st, w.as_bytes())?;
        st.logged_slabs.extend(newly_seen);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::BaseCodec;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn meta_checkpoint_head_satisfies_codec_contract() {
        let sample = MetaCheckpointHead {
            checkpoint_seq: 42,
            chunk_count: 3,
            total_bytes: 120_000,
            payload_digest: ChunkId::from_bytes(b"ckpt-payload").0,
        };
        assert_codec_contract(
            &sample,
            MetaCheckpointHead::encode,
            MetaCheckpointHead::decode,
        );
        assert_rejects_legacy_json(MetaCheckpointHead::decode);
    }

    #[test]
    fn meta_wal_frame_satisfies_codec_contract() {
        let loc = Arc::new(SlabLoc {
            slab_id: SlabId(7),
            primary_node: "node-1".into(),
            primary_replica: [1; 16],
            shards: vec![ShardLoc {
                index: 0,
                replica: [1; 16],
                node: "node-1".into(),
            }],
        });
        let rec = StripeRecord {
            header: StripeHeader {
                version: StripeHeader::VERSION,
                slab_id: SlabId(7),
                stripe_index: 0,
                logical_offset: 0,
                payload_bytes: 1024,
                padded_stripe_bytes: 4096,
                shard_bytes: 4096,
                profile: ErasureProfile::Single,
            },
            location: Arc::clone(&loc),
            shard_disk_offsets: vec![Some(128)],
            shard_digests: vec![ChunkId::from_bytes(b"shard-0")],
        };
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"wal-ptr"),
            slab_id: SlabId(7),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 1024,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let delta = ExtentPtr {
            content_id: ContentId::from_bytes(b"wal-delta"),
            slab_id: SlabId(7),
            byte_offset: 512,
            stored_len: 64,
            raw_len: 1024,
            codec: Codec::Delta,
            delta_base: ptr.as_base().map(|mut b| {
                b.codec = BaseCodec::Zstd;
                b
            }),
        };
        let sample = WalFrame {
            ops: vec![
                WalOp::CheckpointBegin,
                WalOp::Stripe(rec.clone()),
                WalOp::CheckpointStripe(rec),
                WalOp::CommitLive(ptr, 2),
                WalOp::Pin(ptr.content_id, 3),
                WalOp::Release(delta),
                WalOp::Relocated(ptr, delta),
                WalOp::RegisterSlabTotal(SlabId(7), 1024),
                WalOp::RestoreLive(ptr, 4),
                WalOp::RetireSlab(SlabId(7)),
                WalOp::ReleaseIdempotent([0xAB; 32], ptr),
                WalOp::ReleaseToken([0xCD; 32]),
                WalOp::PendingDeleteSlab((*loc).clone()),
                WalOp::CompleteDeleteSlab(SlabId(7)),
            ],
        };
        assert_codec_contract(&sample, WalFrame::encode, WalFrame::decode);
        assert_rejects_legacy_json(WalFrame::decode);
    }

    #[test]
    fn idempotent_release_tokens_survive_wal_replay_and_prevent_double_release() {
        use crate::slab::block_transport::BlockTransport;
        use contracts::replication::ReplicaId;

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-idempotent.img");
        let replica = ReplicaId([1; 16]);
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"shared-wal-extent"),
            slab_id: SlabId(42),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let token = *blake3::hash(b"mig-release-token-1").as_bytes();
        let live_rc = |cas: &CasIndex| -> Option<u64> { cas.refcount_of(ptr.content_id) };

        // Commit shared extent with refcount=2, then record one idempotent release.
        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let (wal, _) =
                MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
            wal.apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(ptr, 2)], Vec::new())),
                |()| {
                    cas.register_slab_bytes(ptr.slab_id, 4096);
                    cas.insert_live(ptr, None, 2)?;
                    Ok(())
                },
            )
            .unwrap();
            wal.apply_idempotent_releases(&cas, &[(token, ptr)])
                .unwrap();
            assert_eq!(live_rc(&cas), Some(1));
        }

        // Reopen WAL from disk: replay must restore rc=1 AND the applied token,
        // and replaying the same token again must be a no-op (rc stays 1).
        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let (wal, _) =
                MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
            assert_eq!(live_rc(&cas), Some(1));
            assert!(cas.release_tokens.lock().contains(&token));

            wal.apply_idempotent_releases(&cas, &[(token, ptr)])
                .unwrap();
            assert_eq!(live_rc(&cas), Some(1));
        }
    }

    #[test]
    fn concurrent_wal_checkpoint_and_idempotent_release_never_deadlock() {
        use crate::slab::block_transport::BlockTransport;
        use contracts::replication::ReplicaId;
        use std::sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        };

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-concurrent-ckpt.img");
        let replica = ReplicaId([2; 16]);
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"concurrent-checkpoint-extent"),
            slab_id: SlabId(77),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let rounds = 96u64;
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = Arc::new(StripeDir::new());
        let cas = Arc::new(CasIndex::new());
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let (wal, _) = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
        let wal = Arc::new(wal);

        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), vec![(ptr, rounds + 1)], Vec::new())),
            |()| {
                cas.register_slab_bytes(ptr.slab_id, 4096);
                cas.insert_live(ptr, None, rounds + 1)?;
                Ok(())
            },
        )
        .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let w_ckpt = Arc::clone(&wal);
        let d_ckpt = Arc::clone(&dir_idx);
        let c_ckpt = Arc::clone(&cas);
        let p_ckpt = Arc::clone(&pending);
        let b_ckpt = Arc::clone(&barrier);
        let done_ckpt = Arc::clone(&done);
        let ckpt_thread = std::thread::spawn(move || {
            b_ckpt.wait();
            while !done_ckpt.load(Ordering::Acquire) {
                w_ckpt
                    .checkpoint_if_needed(&d_ckpt, &c_ckpt, &p_ckpt, None)
                    .unwrap();
            }
            w_ckpt
                .checkpoint_if_needed(&d_ckpt, &c_ckpt, &p_ckpt, None)
                .unwrap();
        });

        let w_rel = Arc::clone(&wal);
        let c_rel = Arc::clone(&cas);
        let b_rel = Arc::clone(&barrier);
        let done_rel = Arc::clone(&done);
        let rel_thread = std::thread::spawn(move || {
            b_rel.wait();
            for i in 0..rounds {
                let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
                w_rel
                    .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                    .unwrap();
                w_rel
                    .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                    .unwrap();
            }
            done_rel.store(true, Ordering::Release);
        });

        ckpt_thread.join().expect("checkpoint thread completed");
        rel_thread.join().expect("release thread completed");
        assert!(
            wal.checkpoint_seq() > 0,
            "expected overlapping >50% ring checkpoint to execute"
        );
        drop(wal);
        drop(transport);

        let transport2 = BlockTransport::new();
        let ring2 = transport2
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_reopen = StripeDir::new();
        let cas_reopen = CasIndex::new();
        let pending_reopen = Mutex::new(HashMap::new());
        let (_wal_reopen, _) =
            MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
                .unwrap();
        assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
        assert_eq!(cas_reopen.release_tokens.lock().len(), rounds as usize);
    }

    #[test]
    fn append_failure_does_not_publish_uncommitted_cas_across_checkpoint_and_reopen() {
        use crate::slab::block_transport::BlockTransport;
        use contracts::replication::ReplicaId;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-append-fail.img");
        let replica = ReplicaId([3; 16]);
        let committed_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"committed-before-append-failure"),
            slab_id: SlabId(51),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let uncommitted_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"uncommitted-after-append-failure"),
            slab_id: SlabId(52),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };

        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let (wal, _) =
                MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();

            // 1. Commit baseline extent durably.
            wal.apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(committed_ptr, 1)], Vec::new())),
                |()| {
                    cas.register_slab_bytes(committed_ptr.slab_id, 4096);
                    cas.insert_live(committed_ptr, None, 1)?;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(cas.refcount_of(committed_ptr.content_id), Some(1));

            // 2. Staging failure must not invoke publish_cas or mutate CAS.
            let publish_ran = AtomicBool::new(false);
            let err = wal
                .apply_committed_stripes(
                    || Err(Error::Conflict("staged validation failed".into())),
                    |()| {
                        publish_ran.store(true, Ordering::SeqCst);
                        cas.insert_live(uncommitted_ptr, None, 1)?;
                        Ok(())
                    },
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Conflict);
            assert!(!publish_ran.load(Ordering::SeqCst));
            assert_eq!(cas.refcount_of(uncommitted_ptr.content_id), None);

            // 3. Fill the ring WAL until remaining free space is smaller than the next frame
            // (while leaving enough slack for a subsequent embedded checkpoint), then attempt to
            // commit `uncommitted_ptr`. The definite append failure must leave CAS untouched.
            let filler_pins: Vec<(ContentId, u64)> = (0..512u32)
                .map(|i| (ContentId::from_bytes(&i.to_be_bytes()), 1))
                .collect();
            let big_pins: Vec<(ContentId, u64)> = (0..2048u32)
                .map(|i| (ContentId::from_bytes(&i.to_be_bytes()), 1))
                .collect();
            let slack = 64 * 1024u64;
            while wal.used_bytes().saturating_add(slack) < wal.capacity_bytes() {
                wal.apply_committed_stripes(
                    || Ok(((), Vec::new(), Vec::new(), filler_pins.clone())),
                    |()| Ok(()),
                )
                .unwrap();
            }

            let append_err = wal
                .apply_committed_stripes(
                    || Ok(((), Vec::new(), vec![(uncommitted_ptr, 1)], big_pins.clone())),
                    |()| {
                        publish_ran.store(true, Ordering::SeqCst);
                        cas.register_slab_bytes(uncommitted_ptr.slab_id, 4096);
                        cas.insert_live(uncommitted_ptr, None, 1)?;
                        Ok(())
                    },
                )
                .unwrap_err();
            assert_eq!(append_err.kind(), ErrorKind::ResourceExhausted);
            assert!(
                !publish_ran.load(Ordering::SeqCst),
                "publish_cas must not run when WAL append fails"
            );
            assert_eq!(cas.refcount_of(uncommitted_ptr.content_id), None);

            // 4. Checkpoint after the definite append failure must succeed and MUST NOT publish
            // `uncommitted_ptr` into the checkpoint snapshot.
            wal.force_checkpoint(&dir_idx, &cas, &pending, None)
                .unwrap();

            // 5. Post-WAL publish_cas failure fences this WAL handle against further checkpoints
            // or publications.
            let fence_err = wal
                .apply_committed_stripes(
                    || {
                        Ok((
                            (),
                            Vec::new(),
                            Vec::new(),
                            vec![(ContentId::from_bytes(b"fence-dummy"), 1)],
                        ))
                    },
                    |()| Err(Error::Conflict("simulated post-wal failure".into())),
                )
                .unwrap_err();
            assert_eq!(fence_err.kind(), ErrorKind::Conflict);
            let ckpt_err = wal
                .force_checkpoint(&dir_idx, &cas, &pending, None)
                .unwrap_err();
            assert_eq!(ckpt_err.kind(), ErrorKind::OutcomeUnknown);
            let pub_err = wal
                .apply_committed_stripes(
                    || Ok(((), Vec::new(), vec![(uncommitted_ptr, 1)], Vec::new())),
                    |()| Ok(()),
                )
                .unwrap_err();
            assert_eq!(pub_err.kind(), ErrorKind::OutcomeUnknown);
        }

        // Reopen from disk: committed extent survives, uncommitted extent is absent.
        let transport2 = BlockTransport::new();
        let ring2 = transport2
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_reopen = StripeDir::new();
        let cas_reopen = CasIndex::new();
        let pending_reopen = Mutex::new(HashMap::new());
        let (_wal_reopen, _) =
            MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
                .unwrap();
        assert_eq!(cas_reopen.refcount_of(committed_ptr.content_id), Some(1));
        assert_eq!(cas_reopen.refcount_of(uncommitted_ptr.content_id), None);
    }

    #[test]
    fn successive_release_intents_with_identical_key_and_extent_both_decrement_while_retry_is_idempotent()
     {
        use crate::slab::block_transport::BlockTransport;
        use contracts::{
            replication::ReplicaId,
            slab::release_intent::{build_release_intent_entry, decode_release_intent_items},
        };

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-successive-intents.img");
        let replica = ReplicaId([4; 16]);
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"recreated-volume-shared-extent"),
            slab_id: SlabId(61),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let domain = b"pool-block-delete";
        let source_key = b"shard/0/vol/1/sector/0";

        let (k1, v1) = build_release_intent_entry(domain, source_key, &[ptr])
            .unwrap()
            .unwrap();
        let (k2, v2) = build_release_intent_entry(domain, source_key, &[ptr])
            .unwrap()
            .unwrap();
        assert_ne!(k1, k2);
        let items1 = decode_release_intent_items(&k1, &v1).unwrap();
        let items1_retry = decode_release_intent_items(&k1, &v1).unwrap();
        let items2 = decode_release_intent_items(&k2, &v2).unwrap();
        let items2_retry = decode_release_intent_items(&k2, &v2).unwrap();

        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let (wal, _) =
                MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();

            // Shared extent held by 1 permanent reference + 2 successive volume lifetimes (rc = 3).
            wal.apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(ptr, 3)], Vec::new())),
                |()| {
                    cas.register_slab_bytes(ptr.slab_id, 4096);
                    cas.insert_live(ptr, None, 3)?;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(cas.refcount_of(ptr.content_id), Some(3));

            // First deletion lifetime + idempotent retry of the same persisted intent.
            wal.apply_idempotent_releases(&cas, &items1).unwrap();
            assert_eq!(cas.refcount_of(ptr.content_id), Some(2));
            wal.apply_idempotent_releases(&cas, &items1_retry).unwrap();
            assert_eq!(cas.refcount_of(ptr.content_id), Some(2));

            // Second deletion lifetime with identical source key and extent pointer must decrement.
            wal.apply_idempotent_releases(&cas, &items2).unwrap();
            assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
            wal.apply_idempotent_releases(&cas, &items2_retry).unwrap();
            assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
        }

        // Reopen from disk and replay both intents: both tokens survived and stay idempotent.
        let transport2 = BlockTransport::new();
        let ring2 = transport2
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_reopen = StripeDir::new();
        let cas_reopen = CasIndex::new();
        let pending_reopen = Mutex::new(HashMap::new());
        let (wal_reopen, _) =
            MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
                .unwrap();
        assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
        wal_reopen
            .apply_idempotent_releases(&cas_reopen, &items1)
            .unwrap();
        wal_reopen
            .apply_idempotent_releases(&cas_reopen, &items2)
            .unwrap();
        assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
    }
}
