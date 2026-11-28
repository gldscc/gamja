#![forbid(unsafe_code)]
//! Zero-overhead `main` fast path and isolated `BranchOverlayView`.

use super::{
    catalog::{WRITE_WAIT, get_branch_from_snapshot, get_branch_in_tx, read_internal_state_tx},
    keys::{self, OverlayEntry},
};
use contracts::branch::{AsOfPoint, BranchId, BranchStatus};
use model::{Error, PreparedReceipt, Result};
use std::{cmp::Ordering, collections::BTreeMap, sync::Arc};
use volume::{Snapshot, Store};

/// Maximum nested parent branch chain depth supported by [`BranchOverlayView`].
pub const MAX_BRANCH_DEPTH: usize = 16;
const SCAN_PAGE: usize = volume::tree::MAX_SCAN;
const MAX_MERGED_SCAN: usize = 4096;
type PeekRow<'a> = (&'a [u8], Option<&'a [u8]>);
type OverlayRow = (Vec<u8>, Option<Vec<u8>>);

/// Zero-overhead dispatch view: `main` + `Latest` bypasses directly to `&Snapshot` (0ns).
pub enum BranchView<'a> {
    MainFast(&'a Snapshot),
    Overlay(BranchOverlayView),
}

impl<'a> BranchView<'a> {
    /// Open a read view. When `branch_id` is `None` or `"main"` and `as_of` is `None` or `Latest`,
    /// returns [`BranchView::MainFast`] immediately with zero allocations or catalog lookups.
    pub fn open(
        store: &Arc<Store>,
        snapshot: &'a Snapshot,
        branch_id: Option<&BranchId>,
        as_of: Option<AsOfPoint>,
    ) -> Result<Self> {
        let is_main = branch_id.is_none_or(BranchId::is_main);
        let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
        if is_main && is_latest {
            return Ok(Self::MainFast(snapshot));
        }
        let target = branch_id.cloned().unwrap_or_else(BranchId::main);
        Ok(Self::Overlay(BranchOverlayView::open(
            Arc::clone(store),
            &target,
            as_of,
        )?))
    }

    /// Point lookup across fast path or branch overlay + time-travel base.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::MainFast(snap) => Ok(snap.get(key)?.map(|v| v.as_slice().to_vec())),
            Self::Overlay(view) => view.get(key),
        }
    }

    /// Prefix scan across fast path or merged branch overlay + time-travel base.
    pub fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::MainFast(snap) => {
                let scan = snap.scan_prefix(prefix, after, limit.min(SCAN_PAGE))?;
                Ok(scan
                    .entries
                    .iter()
                    .filter(|(k, _)| !keys::is_internal_branch_key(k))
                    .cloned()
                    .collect())
            }
            Self::Overlay(view) => view.scan_merged(prefix, after, limit),
        }
    }
}

/// Isolated COW branch & time-travel overlay view over `volume::Store`.
#[derive(Clone)]
pub struct BranchOverlayView {
    store: Arc<Store>,
    branch_id: BranchId,
    chain: Vec<BranchId>,
    as_of_generation: u64,
    base_snapshot: Option<Arc<Snapshot>>,
}

impl BranchOverlayView {
    /// Open a view for `branch_id` (optionally pinned to `as_of`).
    pub fn open(store: Arc<Store>, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        let snap = store.snapshot()?;
        let catalog = super::BranchStore::new(Arc::clone(&store));
        if branch_id.is_main() {
            let as_of_generation = match as_of {
                Some(point) => catalog.resolve_as_of(point)?,
                None => snap.generation(),
            };
            return Ok(Self {
                store,
                branch_id: BranchId::main(),
                chain: Vec::new(),
                as_of_generation,
                base_snapshot: None,
            });
        }

        let mut chain = Vec::new();
        let mut cur = branch_id.clone();
        let mut root_base_gen = snap.generation();
        for depth in 0..MAX_BRANCH_DEPTH {
            let meta = get_branch_from_snapshot(&snap, &cur)?;
            if meta.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            if depth == 0 {
                root_base_gen = meta.base_generation;
            }
            chain.push(meta.branch_id);
            match meta.parent_branch {
                Some(parent) if !parent.is_main() => cur = parent,
                _ => break,
            }
            if depth + 1 == MAX_BRANCH_DEPTH {
                return Err(Error::InvalidArgument(
                    "branch parent chain exceeds maximum nesting depth",
                ));
            }
        }
        let as_of_generation = match as_of {
            Some(AsOfPoint::Latest) | None => root_base_gen,
            Some(point) => catalog.resolve_as_of(point)?,
        };
        Ok(Self {
            store,
            branch_id: branch_id.clone(),
            chain,
            as_of_generation,
            base_snapshot: None,
        })
    }

    /// Attach an exact pinned base `Snapshot` matching `as_of_generation` for direct base reads.
    pub fn with_base_snapshot(mut self, base: Arc<Snapshot>) -> Result<Self> {
        if base.generation() != self.as_of_generation {
            return Err(Error::InvalidArgument(
                "base snapshot generation does not match branch as_of_generation",
            ));
        }
        self.base_snapshot = Some(base);
        Ok(self)
    }

    pub fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    pub const fn as_of_generation(&self) -> u64 {
        self.as_of_generation
    }

    pub fn parent_chain(&self) -> &[BranchId] {
        &self.chain
    }

    /// Read `key` through the bounded parent overlay chain, falling back to `as_of_generation`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let snap = self.store.snapshot()?;
        for bid in &self.chain {
            let okey = keys::branch_overlay_key(bid, key)?;
            if let Some(raw) = snap.get(&okey)? {
                return match keys::decode_overlay_value(&raw)? {
                    OverlayEntry::Live(bytes) => Ok(Some(bytes.to_vec())),
                    OverlayEntry::Tombstone => Ok(None),
                };
            }
        }
        read_base_at(
            &snap,
            self.base_snapshot.as_deref(),
            self.as_of_generation,
            key,
        )
    }

    /// Stage/commit a live key write isolated strictly inside this branch's `\x82br/<id>\0` overlay.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(&[(key, Some(value))])
    }

    /// Stage/commit a receipt-tracked value inside this branch's overlay so online GC marks it live.
    pub fn put_receipt(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
    ) -> Result<()> {
        let payload = keys::encode_receipt_payload(receipt, app_meta)?;
        self.put(key, &payload)
    }

    /// Stage/commit a tombstone (`0x00`) inside this branch's overlay without affecting `main`.
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.write_batch(&[(key, None)])
    }

    /// Atomically apply a batch of puts (`Some(bytes)`) and deletes (`None`) into this branch's overlay.
    pub fn write_batch(&self, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch",
            ));
        }
        if ops.is_empty() {
            return Ok(());
        }
        for &(key, _) in ops {
            if keys::is_internal_branch_key(key) {
                return Err(Error::InvalidArgument(
                    "cannot store internal branch key inside overlay",
                ));
            }
        }
        let branch_id = self.branch_id.clone();
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut meta = get_branch_in_tx(tx, &branch_id)?;
            if meta.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "branch '{}' is not active",
                    branch_id
                )));
            }
            let write_gen = tx.generation().saturating_add(1);
            let mut added_keys = 0u64;
            for &(user_key, value_opt) in ops {
                let okey = keys::branch_overlay_key(&branch_id, user_key)?;
                if tx.get(&okey)?.is_none() {
                    added_keys = added_keys.saturating_add(1);
                }
                match value_opt {
                    Some(val) => {
                        let encoded = keys::encode_live_value(val)?;
                        tx.put(&okey, &encoded)?;
                    }
                    None => {
                        tx.put(&okey, &keys::encode_tombstone())?;
                    }
                }
            }
            meta.overlay_key_count = meta.overlay_key_count.saturating_add(added_keys);
            let encoded_meta =
                serde_json::to_vec(&meta).map_err(|e| Error::Backend(Box::new(e)))?;
            tx.put(&keys::branch_meta_key(&branch_id), &encoded_meta)?;

            let mut state = read_internal_state_tx(tx, &branch_id, meta.base_generation)?;
            state.last_overlay_gen = write_gen;
            tx.put(&keys::branch_state_key(&branch_id), &state.encode())?;
            Ok(())
        })
    }

    /// Merged prefix scan combining parent overlay chain + historical/base snapshot.
    ///
    /// Tombstones (`0x00`) mask shadowed parent/base rows, and internal `\x82branch*` / `\x82br/`
    /// metadata keys are never returned.
    pub fn scan_merged(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if limit == 0 || limit > MAX_MERGED_SCAN {
            return Err(Error::InvalidArgument(
                "scan_merged limit must be within 1..=4096",
            ));
        }
        let snap = self.store.snapshot()?;
        let mut layers: Vec<OverlayLayerScanner<'_>> = self
            .chain
            .iter()
            .map(|bid| OverlayLayerScanner::new(&snap, bid, prefix, after))
            .collect::<Result<Vec<_>>>()?;

        let mut base = BaseLayerScanner::new(
            &snap,
            self.base_snapshot.as_deref(),
            self.as_of_generation,
            prefix,
            after,
        )?;

        let mut out = Vec::with_capacity(limit.min(SCAN_PAGE));
        while out.len() < limit {
            let mut min_key: Option<Vec<u8>> = None;
            for layer in &mut layers {
                if let Some((k, _)) = layer.peek()?
                    && min_key.as_ref().is_none_or(|cur| k < cur.as_slice())
                {
                    min_key = Some(k.to_vec());
                }
            }
            if let Some((bk, _)) = base.peek()?
                && min_key.as_ref().is_none_or(|cur| bk < cur.as_slice())
            {
                min_key = Some(bk.to_vec());
            }
            let Some(chosen_key) = min_key else {
                break;
            };

            let mut resolved: Option<Option<Vec<u8>>> = None;
            for layer in &mut layers {
                if let Some((k, _)) = layer.peek()?
                    && k == chosen_key.as_slice()
                {
                    let (_, val_opt) = layer.take()?;
                    if resolved.is_none() {
                        resolved = Some(val_opt);
                    }
                }
            }
            if let Some((bk, _)) = base.peek()?
                && bk == chosen_key.as_slice()
            {
                let (_, bval) = base.take()?;
                if resolved.is_none() {
                    resolved = Some(bval);
                }
            }
            if let Some(Some(live_val)) = resolved {
                out.push((chosen_key, live_val));
            }
        }
        Ok(out)
    }
}

pub(super) fn read_base_at(
    snap: &Snapshot,
    base_snapshot: Option<&Snapshot>,
    as_of_gen: u64,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    if let Some(base) = base_snapshot
        && base.generation() == as_of_gen
    {
        return Ok(base.get(key)?.map(|v| v.as_slice().to_vec()));
    }
    if snap.generation() == as_of_gen {
        return Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()));
    }
    if snap.may_contain_prefix(keys::BRANCH_HIST_PREFIX) {
        let hist_prefix = keys::branch_hist_prefix(key)?;
        let after = keys::branch_hist_key(key, as_of_gen)?;
        let page = snap.scan_prefix(&hist_prefix, Some(&after), 1)?;
        if let Some((hkey, hval)) = page.entries.first()
            && hkey.starts_with(&hist_prefix)
        {
            return match keys::decode_overlay_value(hval)? {
                OverlayEntry::Live(bytes) => Ok(Some(bytes.to_vec())),
                OverlayEntry::Tombstone => Ok(None),
            };
        }
    }
    Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
}

struct OverlayLayerScanner<'a> {
    snap: &'a Snapshot,
    branch_prefix: Vec<u8>,
    scan_prefix: Vec<u8>,
    next_after: Option<Vec<u8>>,
    exhausted: bool,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> OverlayLayerScanner<'a> {
    fn new(
        snap: &'a Snapshot,
        branch_id: &BranchId,
        user_prefix: &[u8],
        after: Option<&[u8]>,
    ) -> Result<Self> {
        let branch_prefix = keys::branch_overlay_prefix(branch_id);
        let mut scan_prefix = Vec::with_capacity(branch_prefix.len() + user_prefix.len());
        scan_prefix.extend_from_slice(&branch_prefix);
        scan_prefix.extend_from_slice(user_prefix);
        let next_after = match after {
            Some(a) => Some(keys::branch_overlay_key(branch_id, a)?),
            None => None,
        };
        let exhausted = !snap.may_contain_prefix(&scan_prefix);
        Ok(Self {
            snap,
            branch_prefix,
            scan_prefix,
            next_after,
            exhausted,
            buf: Vec::new(),
            pos: 0,
        })
    }

    fn refill(&mut self) -> Result<()> {
        if self.exhausted || self.pos < self.buf.len() {
            return Ok(());
        }
        self.buf.clear();
        self.pos = 0;
        let page =
            self.snap
                .scan_prefix(&self.scan_prefix, self.next_after.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            self.exhausted = true;
            return Ok(());
        }
        for (k, v) in &page.entries {
            let Some(user_key) = k.strip_prefix(self.branch_prefix.as_slice()) else {
                self.exhausted = true;
                break;
            };
            let val_opt = match keys::decode_overlay_value(v)? {
                OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                OverlayEntry::Tombstone => None,
            };
            self.buf.push((user_key.to_vec(), val_opt));
        }
        if page.next_cursor.is_none() {
            self.exhausted = true;
        } else {
            self.next_after = page.next_cursor.clone();
        }
        Ok(())
    }

    fn peek(&mut self) -> Result<Option<PeekRow<'_>>> {
        self.refill()?;
        Ok(self
            .buf
            .get(self.pos)
            .map(|(k, v)| (k.as_slice(), v.as_deref())))
    }

    fn take(&mut self) -> Result<OverlayRow> {
        self.refill()?;
        let item = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        Ok(item)
    }
}

struct BaseLayerScanner<'a> {
    snap: &'a Snapshot,
    base_snapshot: Option<&'a Snapshot>,
    as_of_gen: u64,
    user_prefix: Vec<u8>,
    live_after: Option<Vec<u8>>,
    live_done: bool,
    live_buf: Vec<(Vec<u8>, Vec<u8>)>,
    live_pos: usize,
    hist_enabled: bool,
    hist_entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    hist_keys: Vec<Vec<u8>>,
    hist_pos: usize,
    next_emitted: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

impl<'a> BaseLayerScanner<'a> {
    fn new(
        snap: &'a Snapshot,
        base_snapshot: Option<&'a Snapshot>,
        as_of_gen: u64,
        user_prefix: &[u8],
        after: Option<&[u8]>,
    ) -> Result<Self> {
        let use_direct_base = base_snapshot.is_some_and(|b| b.generation() == as_of_gen)
            || snap.generation() == as_of_gen;
        let hist_enabled = !use_direct_base && snap.may_contain_prefix(keys::BRANCH_HIST_PREFIX);
        let mut hist_entries = BTreeMap::new();
        if hist_enabled {
            let mut hist_scan_prefix =
                Vec::with_capacity(keys::BRANCH_HIST_PREFIX.len() + user_prefix.len());
            hist_scan_prefix.extend_from_slice(keys::BRANCH_HIST_PREFIX);
            hist_scan_prefix.extend_from_slice(user_prefix);
            let mut hcursor: Option<Vec<u8>> = None;
            loop {
                let page = snap.scan_prefix(&hist_scan_prefix, hcursor.as_deref(), SCAN_PAGE)?;
                if page.entries.is_empty() {
                    break;
                }
                for (hk, hv) in &page.entries {
                    let (uk, wgen) = keys::decode_branch_hist_key(hk)?;
                    if !uk.starts_with(user_prefix) {
                        continue;
                    }
                    if after.is_some_and(|a| uk <= a) {
                        continue;
                    }
                    if wgen > as_of_gen && !hist_entries.contains_key(uk) {
                        let val_opt = match keys::decode_overlay_value(hv)? {
                            OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                            OverlayEntry::Tombstone => None,
                        };
                        hist_entries.insert(uk.to_vec(), val_opt);
                    }
                }
                hcursor = page.next_cursor.clone();
                if hcursor.is_none() {
                    break;
                }
            }
        }
        let hist_keys: Vec<Vec<u8>> = hist_entries.keys().cloned().collect();
        Ok(Self {
            snap,
            base_snapshot,
            as_of_gen,
            user_prefix: user_prefix.to_vec(),
            live_after: after.map(|a| a.to_vec()),
            live_done: false,
            live_buf: Vec::new(),
            live_pos: 0,
            hist_enabled,
            hist_entries,
            hist_keys,
            hist_pos: 0,
            next_emitted: None,
        })
    }

    fn refill_live(&mut self) -> Result<()> {
        while self.live_pos >= self.live_buf.len() && !self.live_done {
            self.live_buf.clear();
            self.live_pos = 0;
            let reader = match self.base_snapshot {
                Some(b) if b.generation() == self.as_of_gen => b,
                _ => self.snap,
            };
            let page =
                reader.scan_prefix(&self.user_prefix, self.live_after.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                self.live_done = true;
                break;
            }
            for (k, v) in &page.entries {
                if !keys::is_internal_branch_key(k) {
                    self.live_buf.push((k.clone(), v.clone()));
                }
            }
            if page.next_cursor.is_none() {
                self.live_done = true;
            } else {
                self.live_after = page.next_cursor.clone();
            }
        }
        Ok(())
    }

    fn ensure_next(&mut self) -> Result<()> {
        if self.next_emitted.is_some() {
            return Ok(());
        }
        self.refill_live()?;
        if !self.hist_enabled || self.hist_pos >= self.hist_keys.len() {
            if let Some((k, v)) = self.live_buf.get(self.live_pos) {
                self.next_emitted = Some((k.clone(), Some(v.clone())));
                self.live_pos += 1;
            }
            return Ok(());
        }
        let hk = &self.hist_keys[self.hist_pos];
        match self.live_buf.get(self.live_pos) {
            Some((lk, lv)) => match lk.as_slice().cmp(hk.as_slice()) {
                Ordering::Less => {
                    self.next_emitted = Some((lk.clone(), Some(lv.clone())));
                    self.live_pos += 1;
                }
                Ordering::Equal => {
                    let hval = self.hist_entries.get(hk).cloned().unwrap_or(None);
                    self.next_emitted = Some((hk.clone(), hval));
                    self.live_pos += 1;
                    self.hist_pos += 1;
                }
                Ordering::Greater => {
                    let hval = self.hist_entries.get(hk).cloned().unwrap_or(None);
                    self.next_emitted = Some((hk.clone(), hval));
                    self.hist_pos += 1;
                }
            },
            None => {
                let hval = self.hist_entries.get(hk).cloned().unwrap_or(None);
                self.next_emitted = Some((hk.clone(), hval));
                self.hist_pos += 1;
            }
        }
        Ok(())
    }

    fn peek(&mut self) -> Result<Option<PeekRow<'_>>> {
        self.ensure_next()?;
        Ok(self
            .next_emitted
            .as_ref()
            .map(|(k, v)| (k.as_slice(), v.as_deref())))
    }

    fn take(&mut self) -> Result<OverlayRow> {
        self.ensure_next()?;
        self.next_emitted
            .take()
            .ok_or_else(|| Error::Corruption("base scanner unexpectedly empty".into()))
    }
}
