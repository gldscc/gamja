#![forbid(unsafe_code)]
//! Durable per-shard stack snapshot cuts (`\x82branch_anchor/<stack_id>`) and incarnation fencing.
//!
//! Each stack anchor pins a real `\x82branch_pin/<gen>/stk/<stack_id>/_anchor` entry atomically
//! alongside its immutable `(base_generation, base_timestamp_ms, lease_epoch, phase)` record so:
//! - GC (`visit_branch_owned_receipts`, `PinBounds::branch`) retains historical receipts while
//!   member creation is in progress;
//! - `MetadataStore` and `TableEngine` immediately capture COW pre-images on `main`;
//! - Recovery never substitutes a later generation for an already-anchored shard;
//! - Expired or fenced workers fail closed inside `lock_catalog()` without creating orphan
//!   member branches or deleting branches belonging to a newer lease epoch.

use super::{BranchStore, query::read_main_last_write_gen_snap};
use crate::branch::commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay};
use branch::{
    codec::{State, decode_ref, encode_ref},
    keys,
    view::resolve_as_of_snapshot,
};
use contracts::{
    branch::{AsOfPoint, BranchRef, BranchStatus, CreateBranchReq, DeleteBranchReq},
    branch_stack::stack_anchor_branch_id,
};
use model::{Error, Result, binary};

const ANCHOR_VERSION: u8 = 1;
const ANCHOR_ENCODED_LEN: usize = 1 + 8 + 8 + 8 + 1;

/// Durable lifecycle phase recorded on a shard snapshot anchor for incarnation fencing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AnchorPhase {
    Active = 0,
    Compensating = 1,
    Deleting = 2,
    Released = 3,
}

impl AnchorPhase {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Active),
            1 => Ok(Self::Compensating),
            2 => Ok(Self::Deleting),
            3 => Ok(Self::Released),
            _ => Err(Error::corruption("invalid shard snapshot anchor phase")),
        }
    }
}

/// Immutable shard snapshot cut plus monotonic lease-epoch fence stored under
/// `\x82branch_anchor/<stack_id>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardSnapshotAnchor {
    pub base_generation: u64,
    pub base_timestamp_ms: u64,
    pub lease_epoch: u64,
    pub phase: AnchorPhase,
}

impl ShardSnapshotAnchor {
    fn encode(self) -> [u8; ANCHOR_ENCODED_LEN] {
        let mut buf = [0u8; ANCHOR_ENCODED_LEN];
        buf[0] = ANCHOR_VERSION;
        buf[1..9].copy_from_slice(&self.base_generation.to_be_bytes());
        buf[9..17].copy_from_slice(&self.base_timestamp_ms.to_be_bytes());
        buf[17..25].copy_from_slice(&self.lease_epoch.to_be_bytes());
        buf[25] = self.phase as u8;
        buf
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() != ANCHOR_ENCODED_LEN || raw[0] != ANCHOR_VERSION {
            return Err(Error::corruption("invalid shard snapshot anchor record"));
        }
        Ok(Self {
            base_generation: binary::read_u64_be(&raw[1..9])?,
            base_timestamp_ms: binary::read_u64_be(&raw[9..17])?,
            lease_epoch: binary::read_u64_be(&raw[17..25])?,
            phase: AnchorPhase::from_byte(raw[25])?,
        })
    }
}

fn validate_stack_id(stack_id: &str) -> Result<contracts::branch::BranchId> {
    if stack_id.is_empty() || stack_id.contains('/') || stack_id.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid stack_id for anchor".into()));
    }
    stack_anchor_branch_id(stack_id)
        .map_err(|e| Error::InvalidArgument(format!("invalid stack anchor id: {e}").into()))
}

/// One observation of a settled shard during a stack cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackCutSample {
    pub generation: u64,
    store_generation: u64,
    approval_sequences: [u64; 2],
    approval_term: u64,
}

impl BranchStore {
    /// Establish a durable COW history baseline before sampling a multi-shard cut.
    pub fn prepare_stack_cut(&self) -> Result<()> {
        self.settle_pending_before_snapshot()?;
        let snap = self.store.snapshot()?;
        if snap.scan_prefix(keys::TS, None, 1)?.entries.is_empty() {
            drop(snap);
            self.record_timestamp(self.now_ms())?;
        }
        self.settle_pending_before_snapshot()
    }

    /// Sample a settled generation and its approval watermark for a double-collect cut.
    /// A caller must reject a vector if either sample is unsettled or the two samples disagree.
    pub fn sample_stack_cut(&self) -> Result<Option<StackCutSample>> {
        let (sequences, term) = if let Some(runtime) = &self.runtime {
            runtime.require_writable()?;
            let sequences = runtime.visible_sequences();
            let term = runtime.last_term();
            if !runtime.pending_status()?.is_empty() {
                return Ok(None);
            }
            (sequences, term)
        } else {
            ([0; 2], 0)
        };
        let snap = self.store.snapshot()?;
        let generation = resolve_as_of_snapshot(&snap, AsOfPoint::Latest)?;
        if self
            .runtime
            .as_ref()
            .is_some_and(|rt| rt.visible_sequences() != sequences || rt.last_term() != term)
        {
            return Ok(None);
        }
        Ok(Some(StackCutSample {
            generation,
            store_generation: snap.generation(),
            approval_sequences: sequences,
            approval_term: term,
        }))
    }

    /// Establish (or idempotently load) an immutable shard snapshot cut for `stack_id`, pinned
    /// by a real `\x82branch_pin/<gen>/stk/<stack_id>/_anchor` entry so GC retains historical
    /// receipts and COW history captures concurrent `main` writes immediately.
    ///
    /// Recovery or lease takeover (`lease_epoch > existing.lease_epoch`) preserves the exact
    /// persisted `(base_generation, base_timestamp_ms)` and never substitutes a later generation.
    pub fn anchor_snapshot_cut(
        &self,
        stack_id: &str,
        as_of: AsOfPoint,
        cut_timestamp_ms: Option<u64>,
        lease_epoch: u64,
    ) -> Result<ShardSnapshotAnchor> {
        let anchor_branch_id = validate_stack_id(stack_id)?;
        if lease_epoch == 0 {
            return Err(Error::InvalidArgument(
                "stack lease_epoch must be >= 1".into(),
            ));
        }

        self.settle_pending_before_snapshot()?;

        let now_ms = cut_timestamp_ms.unwrap_or_else(|| self.now_ms());
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);

        if let Some(existing) = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)? {
            drop(snap);
            if existing.phase != AnchorPhase::Active {
                return Err(Error::Conflict(
                    format!(
                        "stack '{stack_id}' anchor is fenced in phase {:?}",
                        existing.phase
                    )
                    .into(),
                ));
            }
            if lease_epoch < existing.lease_epoch {
                return Err(Error::Conflict(
                    format!(
                        "stale lease epoch {lease_epoch} < {} for stack '{stack_id}'",
                        existing.lease_epoch
                    )
                    .into(),
                ));
            }
            if lease_epoch == existing.lease_epoch {
                return Ok(existing);
            }
            let updated = ShardSnapshotAnchor {
                lease_epoch,
                ..existing
            };
            let ops = [OwnedKvOp::Put(anchor_key, updated.encode().to_vec())];
            commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
            return Ok(updated);
        }

        let current_gen = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
        let (base_generation, base_timestamp_ms) = match as_of {
            AsOfPoint::Latest => (current_gen, now_ms),
            AsOfPoint::Generation(g) => (
                resolve_as_of_snapshot(&snap, AsOfPoint::Generation(g))?,
                now_ms,
            ),
            AsOfPoint::TimestampMs(ts) => (
                resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(ts))?,
                ts,
            ),
        };
        let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        drop(snap);

        let anchor = ShardSnapshotAnchor {
            base_generation,
            base_timestamp_ms,
            lease_epoch,
            phase: AnchorPhase::Active,
        };
        let pin_state = State {
            base_main_write_gen,
            base_target_overlay_gen: 0,
            last_overlay_gen: 0,
        };
        let mut ops = vec![
            OwnedKvOp::Put(anchor_key, anchor.encode().to_vec()),
            OwnedKvOp::Put(
                keys::branch_pin_key(base_generation, &anchor_branch_id),
                pin_state.encode().to_vec(),
            ),
            OwnedKvOp::Put(
                keys::branch_ts_key(base_timestamp_ms, base_generation).to_vec(),
                base_generation.to_be_bytes().to_vec(),
            ),
        ];
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        self.pin_cache.note_pin_created();
        let result = commit_branch_ops(&self.store, self.bridge(), &ops, true);
        if result.is_err() {
            self.pin_cache.note_pin_deleted();
        }
        result.map(|()| anchor)
    }

    /// Advance the durable shard fence epoch/phase for `stack_id` so any stale worker holding
    /// an earlier `lease_epoch` (or attempting creation during compensation/deletion) is rejected
    /// atomically inside `lock_catalog()`.
    pub fn fence_snapshot_anchor(
        &self,
        stack_id: &str,
        lease_epoch: u64,
        phase: AnchorPhase,
    ) -> Result<Option<ShardSnapshotAnchor>> {
        let _ = validate_stack_id(stack_id)?;
        if !matches!(phase, AnchorPhase::Compensating | AnchorPhase::Deleting) || lease_epoch == 0 {
            return Err(Error::InvalidArgument(
                "invalid anchor fence phase or epoch".into(),
            ));
        }
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let existing = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)?;
        drop(snap);

        if let Some(existing) = existing {
            if lease_epoch < existing.lease_epoch
                || (existing.phase == AnchorPhase::Deleting && phase != AnchorPhase::Deleting)
            {
                return Err(Error::Conflict(
                    format!("stack '{stack_id}' anchor phase or lease epoch is fenced").into(),
                ));
            }
            if existing.lease_epoch == lease_epoch && existing.phase == phase {
                return Ok(Some(existing));
            }
        }
        let updated = ShardSnapshotAnchor {
            base_generation: existing.map_or(0, |anchor| anchor.base_generation),
            base_timestamp_ms: existing.map_or(0, |anchor| anchor.base_timestamp_ms),
            lease_epoch,
            phase,
        };
        let ops = [OwnedKvOp::Put(anchor_key, updated.encode().to_vec())];
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(Some(updated))
    }

    /// Create a stack member branch fenced by `(stack_id, expected_epoch)` and pinned strictly
    /// to the shard's immutable anchored `base_generation`.
    ///
    /// Fails closed with `Error::Conflict` if the shard anchor is missing, transitioned to
    /// `Compensating`/`Deleting`, or owned by a different `lease_epoch`. Idempotent if the exact
    /// member branch already exists at the anchored generation.
    pub fn fenced_create_branch(
        &self,
        req: &CreateBranchReq,
        stack_id: &str,
        expected_epoch: u64,
    ) -> Result<BranchRef> {
        req.validate()?;
        let _ = validate_stack_id(stack_id)?;
        if req.parent_branch.is_some() {
            return Err(Error::InvalidArgument(
                "fenced stack member branch cannot specify a parent branch".into(),
            ));
        }

        let now_ms = self.now_ms();
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let Some(anchor) = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)? else {
            return Err(Error::Conflict(
                format!("stack '{stack_id}' anchor missing; create fenced").into(),
            ));
        };
        if anchor.phase != AnchorPhase::Active || anchor.lease_epoch != expected_epoch {
            return Err(Error::Conflict(
                format!(
                    "stack '{stack_id}' create fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                    anchor.phase, anchor.lease_epoch
                )
                .into(),
            ));
        }
        if let Some(AsOfPoint::Generation(requested_gen)) = req.as_of
            && requested_gen != anchor.base_generation
        {
            return Err(Error::Conflict(
                format!(
                    "stack '{stack_id}' requested generation {requested_gen} differs from anchored generation {}",
                    anchor.base_generation
                )
                .into(),
            ));
        }

        let meta_key = keys::branch_meta_key(&req.branch_id);
        if let Some(existing) = snap.get_with(&meta_key, decode_ref)? {
            drop(snap);
            if existing.status == BranchStatus::Active
                && existing.scope == req.scope
                && existing.base_generation == anchor.base_generation
            {
                return Ok(existing);
            }
            return Err(Error::Conflict(
                format!(
                    "branch '{}' already exists with incompatible state",
                    req.branch_id
                )
                .into(),
            ));
        }

        let base_generation = anchor.base_generation;
        let base_timestamp_ms = anchor.base_timestamp_ms;
        let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
        drop(snap);

        let branch_ref = BranchRef {
            branch_id: req.branch_id.clone(),
            parent_branch: None,
            scope: req.scope.clone(),
            base_generation,
            base_timestamp_ms,
            created_at_ms: now_ms,
            overlay_key_count: 0,
            status: BranchStatus::Active,
        };
        let encoded_ref = encode_ref(&branch_ref)?;
        let state = State {
            base_main_write_gen,
            base_target_overlay_gen: 0,
            last_overlay_gen: 0,
        };
        let encoded_state = state.encode().to_vec();
        let ops = [
            OwnedKvOp::Put(meta_key, encoded_ref),
            OwnedKvOp::Put(
                keys::branch_pin_key(base_generation, &req.branch_id),
                encoded_state.clone(),
            ),
            OwnedKvOp::Put(keys::branch_state_key(&req.branch_id), encoded_state),
        ];
        self.pin_cache.note_pin_created();
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(branch_ref)
    }

    /// Delete a stack member branch fenced by `(stack_id, expected_epoch, required_phase)`.
    ///
    /// - Under `AnchorPhase::Compensating`: requires the shard anchor to exist with
    ///   `phase == Compensating && lease_epoch == expected_epoch` so an expired worker cannot
    ///   delete branches belonging to a resumed creation epoch.
    /// - Under `AnchorPhase::Deleting`: if an anchor still exists (deleting a Creating stack),
    ///   requires `phase == Deleting && lease_epoch == expected_epoch`.
    /// - Idempotently returns `Ok(())` if the member branch is already absent.
    pub fn fenced_delete_branch(
        &self,
        req: &DeleteBranchReq,
        stack_id: &str,
        expected_epoch: u64,
        required_phase: AnchorPhase,
    ) -> Result<()> {
        req.validate()?;
        let _ = validate_stack_id(stack_id)?;
        if !matches!(
            required_phase,
            AnchorPhase::Compensating | AnchorPhase::Deleting
        ) {
            return Err(Error::InvalidArgument(
                "fenced_delete_branch requires Compensating or Deleting phase".into(),
            ));
        }

        let _catalog_guard = lock_catalog();
        let _overlay_guard = lock_overlay(&req.branch_id);
        let snap = self.store.snapshot()?;
        let anchor = snap.get_with(
            &keys::branch_anchor_key(stack_id),
            ShardSnapshotAnchor::decode,
        )?;
        match required_phase {
            AnchorPhase::Compensating => match anchor {
                Some(a) => {
                    if a.phase != AnchorPhase::Compensating || a.lease_epoch != expected_epoch {
                        return Err(Error::Conflict(
                            format!(
                                "stack '{stack_id}' compensation delete fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                                a.phase, a.lease_epoch
                            )
                            .into(),
                        ));
                    }
                }
                None => {
                    // If neither the anchor nor the member branch exists (e.g. failure occurred
                    // before anchoring this shard), deletion is a verified no-op; if a member
                    // branch exists without its anchor, fail closed.
                    let meta_key = keys::branch_meta_key(&req.branch_id);
                    if snap.get_with(&meta_key, decode_ref)?.is_none() {
                        return Ok(());
                    }
                    return Err(Error::Conflict(
                        format!("stack '{stack_id}' anchor missing; compensation delete fenced")
                            .into(),
                    ));
                }
            },
            AnchorPhase::Deleting => {
                if let Some(a) = anchor
                    && (a.phase != AnchorPhase::Deleting || a.lease_epoch != expected_epoch)
                {
                    return Err(Error::Conflict(
                        format!(
                            "stack '{stack_id}' delete fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                            a.phase, a.lease_epoch
                        )
                        .into(),
                    ));
                }
            }
            AnchorPhase::Active | AnchorPhase::Released => unreachable!(),
        }
        if crate::backup::is_branch_worm_locked(&snap, req.branch_id.as_str())? {
            return Err(Error::Unauthorized);
        }
        let meta_key = keys::branch_meta_key(&req.branch_id);
        let Some(branch_ref) = snap.get_with(&meta_key, decode_ref)? else {
            return Ok(());
        };
        drop(snap);

        if branch_ref.status != BranchStatus::Deleted {
            let mut fenced = branch_ref.clone();
            fenced.status = BranchStatus::Deleted;
            let fence_ops = [OwnedKvOp::Put(meta_key, encode_ref(&fenced)?)];
            commit_branch_ops(&self.store, self.bridge(), &fence_ops, true)?;
        }
        self.finalize_fenced_branch_delete(&branch_ref)
    }

    /// Release the shard snapshot anchor and its `\x82branch_pin/` entry after stack creation
    /// reaches `Ready` or after compensation/deletion confirms all member branches are removed.
    pub fn release_snapshot_anchor(&self, stack_id: &str, expected_epoch: u64) -> Result<()> {
        let anchor_branch_id = validate_stack_id(stack_id)?;
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let existing = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)?;
        drop(snap);
        if expected_epoch == 0 {
            return Err(Error::InvalidArgument(
                "invalid anchor release epoch".into(),
            ));
        }
        if let Some(existing) = existing {
            if expected_epoch < existing.lease_epoch {
                return Err(Error::Conflict(
                    format!(
                        "stale lease epoch {expected_epoch} cannot release anchor for '{stack_id}'"
                    )
                    .into(),
                ));
            }
            if existing.phase == AnchorPhase::Released && existing.lease_epoch == expected_epoch {
                return Ok(());
            }
        }

        // Keep the terminal fence in the same replicated batch as the pin removal, including
        // on shards that never acquired a pin before compensation.
        let released = ShardSnapshotAnchor {
            base_generation: 0,
            base_timestamp_ms: 0,
            lease_epoch: expected_epoch,
            phase: AnchorPhase::Released,
        };
        let mut ops = vec![OwnedKvOp::Put(anchor_key, released.encode().to_vec())];
        if let Some(existing) = existing.filter(|anchor| anchor.phase != AnchorPhase::Released) {
            ops.push(OwnedKvOp::Delete(keys::branch_pin_key(
                existing.base_generation,
                &anchor_branch_id,
            )));
        }
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    /// Inspect an existing shard snapshot anchor (primarily for diagnostics and tests).
    pub fn get_snapshot_anchor(&self, stack_id: &str) -> Result<Option<ShardSnapshotAnchor>> {
        let _ = validate_stack_id(stack_id)?;
        let snap = self.store.snapshot()?;
        Ok(snap
            .get_with(
                &keys::branch_anchor_key(stack_id),
                ShardSnapshotAnchor::decode,
            )?
            .filter(|anchor| anchor.phase != AnchorPhase::Released))
    }
}
