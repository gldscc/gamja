#![forbid(unsafe_code)]
//! O(1) COW Branch Catalog backed by `volume::Store`.

use super::{
    diff_merge, keys,
    overlay::{BranchOverlayView, MAX_BRANCH_DEPTH},
};
use crate::{SCAN_PAGE, WRITE_WAIT};
use contracts::branch::{
    AsOfPoint, BranchDiffEntry, BranchId, BranchPort, BranchRef, BranchScope, BranchStatus,
    CreateBranchReq, DeleteBranchReq, DiffBranchReq, MAX_BRANCH_ID_BYTES, MAX_BRANCH_SCOPE_BYTES,
    MergeBranchReq, MergeReport,
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, seal_blake3_frame_with, verify_blake3_frame},
    time::unix_now_ms,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use volume::{Snapshot, Store, Transaction};

const BRANCH_REF_MAGIC: &[u8; 6] = b"GJBR01";
const BRANCH_REF_VERSION: u16 = 1;
const BRANCH_REF_MIN_BODY_BYTES: usize = 2 + 2 + 1 + 1 + 2 + 8 * 4 + 1;

/// Encodes a [`BranchRef`] into the canonical `GJBR01` BLAKE3-sealed binary frame shared with `table`.
pub(super) fn encode_branch_ref(meta: &BranchRef) -> Result<Vec<u8>> {
    meta.scope.validate()?;
    seal_blake3_frame_with(BRANCH_REF_MAGIC, 96, |out| {
        let mut w = BinaryWriter::from_vec(std::mem::take(out));
        let res = (|| -> Result<()> {
            w.write_u16_be(BRANCH_REF_VERSION);
            w.write_str_u16(
                meta.branch_id.as_str(),
                MAX_BRANCH_ID_BYTES,
                "branch_id",
                Endian::Big,
            )?;
            w.write_opt_str_u16(
                meta.parent_branch.as_ref().map(BranchId::as_str),
                MAX_BRANCH_ID_BYTES,
                "parent_branch",
                Endian::Big,
            )?;
            let scope_tag = match &meta.scope {
                BranchScope::Bucket(_) => 0u8,
                BranchScope::Table(_) => 1u8,
                BranchScope::Volume(_) => 2u8,
                BranchScope::Namespace(_) => 3u8,
            };
            w.write_u8(scope_tag);
            w.write_str_u16(
                meta.scope.target(),
                MAX_BRANCH_SCOPE_BYTES,
                "branch_scope",
                Endian::Big,
            )?;
            w.write_u64_be(meta.base_generation);
            w.write_u64_be(meta.base_timestamp_ms);
            w.write_u64_be(meta.created_at_ms);
            w.write_u64_be(meta.overlay_key_count);
            w.write_u8(match meta.status {
                BranchStatus::Active => 0,
                BranchStatus::Merged => 1,
                BranchStatus::Deleted => 2,
            });
            Ok(())
        })();
        *out = w.into_bytes();
        res
    })
}

/// Decodes and BLAKE3-verifies a `GJBR01` [`BranchRef`] frame (hard-cut: rejects legacy JSON).
pub(super) fn decode_branch_ref(bytes: &[u8]) -> Result<BranchRef> {
    let body = verify_blake3_frame(bytes, BRANCH_REF_MAGIC, BRANCH_REF_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "BranchRef");
    let version = r.read_u16_be()?;
    if version != BRANCH_REF_VERSION {
        return Err(Error::Corruption(format!(
            "corrupt BranchRef: unsupported version {version}"
        )));
    }
    let branch_id_str = r.read_str_u16(MAX_BRANCH_ID_BYTES, "branch_id", Endian::Big)?;
    let branch_id = BranchId::parse(branch_id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in BranchRef frame".into()))?;
    let parent_branch = r
        .read_opt_str_u16(MAX_BRANCH_ID_BYTES, "parent_branch", Endian::Big)?
        .map(|s| {
            BranchId::parse(s)
                .map_err(|_| Error::Corruption("invalid parent_branch in BranchRef frame".into()))
        })
        .transpose()?;
    let scope_tag = r.read_u8()?;
    let target = r
        .read_str_u16(MAX_BRANCH_SCOPE_BYTES, "branch_scope", Endian::Big)?
        .to_owned();
    let scope = match scope_tag {
        0 => BranchScope::Bucket(target),
        1 => BranchScope::Table(target),
        2 => BranchScope::Volume(target),
        3 => BranchScope::Namespace(target),
        other => {
            return Err(Error::Corruption(format!(
                "corrupt BranchRef: unknown scope tag {other}"
            )));
        }
    };
    scope
        .validate()
        .map_err(|_| Error::Corruption("invalid scope in BranchRef frame".into()))?;
    let base_generation = r.read_u64_be()?;
    let base_timestamp_ms = r.read_u64_be()?;
    let created_at_ms = r.read_u64_be()?;
    let overlay_key_count = r.read_u64_be()?;
    let status = match r.read_u8()? {
        0 => BranchStatus::Active,
        1 => BranchStatus::Merged,
        2 => BranchStatus::Deleted,
        other => {
            return Err(Error::Corruption(format!(
                "corrupt BranchRef: unknown status tag {other}"
            )));
        }
    };
    r.finish()?;
    Ok(BranchRef {
        branch_id,
        parent_branch,
        scope,
        base_generation,
        base_timestamp_ms,
        created_at_ms,
        overlay_key_count,
        status,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct BranchInternalState {
    pub base_main_write_gen: u64,
    pub base_target_overlay_gen: u64,
    pub last_overlay_gen: u64,
}

impl BranchInternalState {
    pub(super) fn encode(self) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[..8].copy_from_slice(&self.base_main_write_gen.to_be_bytes());
        buf[8..16].copy_from_slice(&self.base_target_overlay_gen.to_be_bytes());
        buf[16..].copy_from_slice(&self.last_overlay_gen.to_be_bytes());
        buf
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 24 {
            return Err(Error::Corruption("invalid branch internal state".into()));
        }
        Ok(Self {
            base_main_write_gen: model::binary::read_u64_be(&bytes[..8])?,
            base_target_overlay_gen: model::binary::read_u64_be(&bytes[8..16])?,
            last_overlay_gen: model::binary::read_u64_be(&bytes[16..])?,
        })
    }
}

/// Embedded O(1) COW branch catalog and transaction coordinator.
#[derive(Clone)]
pub struct BranchStore {
    store: Arc<Store>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl BranchStore {
    /// Open a branch store over an existing `volume::Store` using system wall-clock milliseconds.
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            clock_ms: Arc::new(unix_now_ms),
        }
    }

    /// Open a branch store with an explicit deterministic millisecond clock (useful for tests).
    pub fn with_clock(store: Arc<Store>, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self { store, clock_ms }
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Current timestamp in milliseconds from this store's clock.
    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    /// Open a [`BranchOverlayView`] for a branch and optional `as_of` target.
    pub fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BranchOverlayView> {
        BranchOverlayView::open(Arc::clone(&self.store), branch_id, as_of)
    }

    /// Record a timestamp-to-generation index entry for `AsOfPoint::TimestampMs` time-travel.
    pub fn record_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let gen_num = tx.generation();
            tx.put(
                &keys::branch_ts_key(timestamp_ms, gen_num),
                &gen_num.to_be_bytes(),
            )?;
            Ok(gen_num)
        })
    }

    /// Write a key on `main`, saving a COW pre-image in `\x82branch_hist/` whenever active
    /// branch pins exist so pinned branches and `as_of` time-travel survive mutations and reopen.
    pub fn put_main(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                "cannot overwrite internal branch keyspace",
            ));
        }
        let now_ms = self.now_ms();
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let write_gen = tx.generation().saturating_add(1);
            record_main_preimage(tx, key, write_gen)?;
            tx.put(keys::BRANCH_MAIN_LAST_GEN_KEY, &write_gen.to_be_bytes())?;
            tx.put(
                &keys::branch_ts_key(now_ms, write_gen),
                &write_gen.to_be_bytes(),
            )?;
            tx.put(key, value)?;
            Ok(write_gen)
        })
    }

    /// Delete a key on `main`, saving a COW pre-image in `\x82branch_hist/`.
    pub fn delete_main(&self, key: &[u8]) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                "cannot delete internal branch keyspace",
            ));
        }
        let now_ms = self.now_ms();
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let write_gen = tx.generation().saturating_add(1);
            record_main_preimage(tx, key, write_gen)?;
            tx.put(keys::BRANCH_MAIN_LAST_GEN_KEY, &write_gen.to_be_bytes())?;
            tx.put(
                &keys::branch_ts_key(now_ms, write_gen),
                &write_gen.to_be_bytes(),
            )?;
            tx.delete(key)?;
            Ok(write_gen)
        })
    }

    /// Create a new branch in a single atomic metadata transaction (`O(1)`, 0 data bytes copied).
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        let now_ms = self.now_ms();
        let resolved_as_of_gen = match req.as_of {
            Some(AsOfPoint::Generation(g)) => Some(self.resolve_as_of(AsOfPoint::Generation(g))?),
            Some(AsOfPoint::TimestampMs(ts)) => {
                Some(self.resolve_as_of(AsOfPoint::TimestampMs(ts))?)
            }
            Some(AsOfPoint::Latest) | None => None,
        };

        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let meta_key = keys::branch_meta_key(&req.branch_id);
            if tx.get(&meta_key)?.is_some() {
                return Err(Error::Conflict(format!(
                    "branch '{}' already exists",
                    req.branch_id
                )));
            }
            let (parent_base_gen, base_target_overlay_gen) =
                validate_parent_chain_in_tx(tx, req.parent_branch.as_ref())?;
            let current_gen = tx.generation();
            let base_generation = match resolved_as_of_gen {
                Some(g) => g,
                None => parent_base_gen.unwrap_or(current_gen),
            };
            let base_timestamp_ms = match req.as_of {
                Some(AsOfPoint::TimestampMs(ts)) => ts,
                _ => now_ms,
            };
            let base_main_write_gen = read_main_last_write_gen_tx(tx)?;
            let branch_ref = BranchRef {
                branch_id: req.branch_id.clone(),
                parent_branch: req.parent_branch.clone(),
                scope: req.scope.clone(),
                base_generation,
                base_timestamp_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            let encoded_ref = encode_branch_ref(&branch_ref)?;
            let state = BranchInternalState {
                base_main_write_gen,
                base_target_overlay_gen,
                last_overlay_gen: 0,
            };
            tx.put(&meta_key, &encoded_ref)?;
            tx.put(
                &keys::branch_pin_key(base_generation, &req.branch_id),
                &state.encode(),
            )?;
            tx.put(
                &keys::branch_ts_key(now_ms, base_generation),
                &base_generation.to_be_bytes(),
            )?;
            Ok(branch_ref)
        })
    }

    /// Fetch branch metadata (`"main"` synthesizes a live trunk descriptor).
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        let snap = self.store.snapshot()?;
        get_branch_from_snapshot(&snap, branch_id)
    }

    /// List all branches in the catalog, optionally filtered by [`BranchScope`].
    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let snap = self.store.snapshot()?;
        list_branches_from_snapshot(&snap, scope)
    }

    /// Delete a branch, removing its pin and all `\x82br/<id>\0*` overlay keys.
    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        let snap_check = self.store.snapshot()?;
        if crate::backup::is_branch_worm_locked(&snap_check, req.branch_id.as_str())? {
            return Err(Error::Unauthorized);
        }
        drop(snap_check);
        let branch_ref = self.get_branch(&req.branch_id)?;
        let active_branches = self.list_branches(None)?;
        for other in &active_branches {
            if other.branch_id != req.branch_id
                && other.status == BranchStatus::Active
                && other.parent_branch.as_ref() == Some(&req.branch_id)
            {
                return Err(Error::Conflict(format!(
                    "cannot delete branch '{}' while child branch '{}' is active",
                    req.branch_id, other.branch_id
                )));
            }
        }

        // Remove all overlay keys first in bounded batches so GC pins stay intact until empty.
        let overlay_prefix = keys::branch_overlay_prefix(&req.branch_id);
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(4)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&overlay_prefix, cursor.as_deref(), batch_limit)?;
            if page.entries.is_empty() {
                break;
            }
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            if let Some(last) = keys_to_del.last() {
                cursor = Some(last.clone());
            }
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                for key in &keys_to_del {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            if page.next_cursor.is_none() {
                break;
            }
        }

        // Atomically drop catalog record, pin marker, and state marker.
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let meta_key = keys::branch_meta_key(&req.branch_id);
            if let Some(raw) = tx.get(&meta_key)? {
                let current = decode_branch_ref(&raw)?;
                tx.delete(&keys::branch_pin_key(
                    current.base_generation,
                    &req.branch_id,
                ))?;
            } else {
                tx.delete(&keys::branch_pin_key(
                    branch_ref.base_generation,
                    &req.branch_id,
                ))?;
            }
            tx.delete(&meta_key)?;
            tx.delete(&keys::branch_state_key(&req.branch_id))?;
            Ok(())
        })
    }

    /// Compute `O(|delta|)` key differences between `source_branch` and `target_branch`.
    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        diff_merge::diff_branches(&self.store, req)
    }

    /// Atomically merge `source_branch` into `target_branch` under the requested [`contracts::branch::MergeStrategy`].
    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        diff_merge::merge_branch(&self.store, req, self.now_ms())
    }

    /// Resolve an [`AsOfPoint`] into an exact store generation.
    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        let snap = self.store.snapshot()?;
        let current_gen = snap.generation();
        match as_of {
            AsOfPoint::Latest => Ok(current_gen),
            AsOfPoint::Generation(g) => {
                if g > current_gen {
                    return Err(Error::NotFound);
                }
                Ok(g)
            }
            AsOfPoint::TimestampMs(ts) => {
                if !snap.may_contain_prefix(keys::BRANCH_TS_PREFIX) {
                    return Err(Error::NotFound);
                }
                let bound = keys::branch_ts_upper_bound(ts);
                let page = snap.scan_reverse(Some(&bound), 1)?;
                let Some((key, _)) = page.entries.first() else {
                    return Err(Error::NotFound);
                };
                if !key.starts_with(keys::BRANCH_TS_PREFIX) {
                    return Err(Error::NotFound);
                }
                let (entry_ts, entry_gen) = keys::decode_branch_ts_key(key)?;
                if entry_ts > ts {
                    return Err(Error::NotFound);
                }
                Ok(entry_gen)
            }
        }
    }
}

impl BranchPort for BranchStore {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        Self::create_branch(self, req)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        Self::get_branch(self, branch_id)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        Self::list_branches(self, scope)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        Self::delete_branch(self, req)
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        Self::diff_branches(self, req)
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Self::merge_branch(self, req)
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        Self::resolve_as_of(self, as_of)
    }
}

pub(super) fn get_branch_from_snapshot(snap: &Snapshot, branch_id: &BranchId) -> Result<BranchRef> {
    if branch_id.is_main() {
        return Ok(BranchRef {
            branch_id: BranchId::main(),
            parent_branch: None,
            scope: BranchScope::Namespace("main".into()),
            base_generation: snap.generation(),
            base_timestamp_ms: 0,
            created_at_ms: 0,
            overlay_key_count: 0,
            status: BranchStatus::Active,
        });
    }
    let key = keys::branch_meta_key(branch_id);
    let Some(raw) = snap.get(&key)? else {
        return Err(Error::NotFound);
    };
    decode_branch_ref(&raw)
}

pub(super) fn list_branches_from_snapshot(
    snap: &Snapshot,
    scope: Option<&BranchScope>,
) -> Result<Vec<BranchRef>> {
    if !snap.may_contain_prefix(keys::BRANCH_PREFIX) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::BRANCH_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(keys::BRANCH_PREFIX) {
                return Ok(out);
            }
            let item = decode_branch_ref(value)?;
            if scope.is_none_or(|wanted| &item.scope == wanted) {
                out.push(item);
            }
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(out)
}

pub(super) fn get_branch_in_tx(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
) -> Result<BranchRef> {
    let key = keys::branch_meta_key(branch_id);
    let Some(raw) = tx.get(&key)? else {
        return Err(Error::NotFound);
    };
    decode_branch_ref(&raw)
}

pub(super) fn read_internal_state_tx(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
    base_generation: u64,
) -> Result<BranchInternalState> {
    if let Some(raw) = tx.get(&keys::branch_state_key(branch_id))? {
        return BranchInternalState::decode(&raw);
    }
    if let Some(raw) = tx.get(&keys::branch_pin_key(base_generation, branch_id))? {
        return BranchInternalState::decode(&raw);
    }
    Ok(BranchInternalState::default())
}

pub(super) fn read_main_last_write_gen_tx(tx: &mut Transaction<'_>) -> Result<u64> {
    match tx.get(keys::BRANCH_MAIN_LAST_GEN_KEY)? {
        Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw),
        Some(_) => Err(Error::Corruption("invalid main last_write_gen".into())),
        None => Ok(0),
    }
}

pub(super) fn has_any_branch_pins_tx(tx: &mut Transaction<'_>) -> Result<bool> {
    let scan = tx.scan(Some(keys::BRANCH_PIN_PREFIX), 1)?;
    Ok(scan
        .entries
        .first()
        .is_some_and(|(k, _)| k.starts_with(keys::BRANCH_PIN_PREFIX)))
}

pub(super) fn record_main_preimage_if_pinned(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
) -> Result<()> {
    if !has_any_branch_pins_tx(tx)? {
        return Ok(());
    }
    record_main_preimage(tx, user_key, write_gen)
}

pub(super) fn record_main_preimage(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
) -> Result<()> {
    let old = tx.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let hist_key = keys::branch_hist_key(user_key, write_gen)?;
    tx.put(&hist_key, &encoded)
}

fn validate_parent_chain_in_tx(
    tx: &mut Transaction<'_>,
    parent: Option<&BranchId>,
) -> Result<(Option<u64>, u64)> {
    let Some(first_parent) = parent else {
        return Ok((None, 0));
    };
    if first_parent.is_main() {
        return Ok((None, 0));
    }
    let mut cur = first_parent.clone();
    let mut first_base = None;
    let mut first_overlay_gen = 0u64;
    for depth in 0..MAX_BRANCH_DEPTH {
        let meta = get_branch_in_tx(tx, &cur)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(format!(
                "parent branch '{}' is not active",
                cur
            )));
        }
        if depth == 0 {
            first_base = Some(meta.base_generation);
            first_overlay_gen =
                read_internal_state_tx(tx, &cur, meta.base_generation)?.last_overlay_gen;
        }
        match meta.parent_branch {
            Some(next) if !next.is_main() => cur = next,
            _ => return Ok((first_base, first_overlay_gen)),
        }
    }
    Err(Error::InvalidArgument(
        "branch parent chain exceeds maximum nesting depth",
    ))
}
