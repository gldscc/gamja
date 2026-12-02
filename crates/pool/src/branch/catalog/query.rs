#![forbid(unsafe_code)]
//! Read-only branch catalog queries and `as_of` snapshot/transaction helpers.

use super::BranchStore;
use crate::SCAN_PAGE;
use branch::{
    codec::{BranchInternalState, decode_branch_ref},
    keys,
    view::{get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::branch::{AsOfPoint, BranchId, BranchRef, BranchScope};
use model::{Error, Result};
use volume::{Snapshot, Transaction};

impl BranchStore {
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

    /// Resolve an [`AsOfPoint`] into an exact store generation.
    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        let snap = self.store.snapshot()?;
        resolve_as_of_snapshot(&snap, as_of)
    }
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

pub(in crate::branch) fn get_branch_in_tx(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
) -> Result<BranchRef> {
    let key = keys::branch_meta_key(branch_id);
    let Some(raw) = tx.get(&key)? else {
        return Err(Error::NotFound);
    };
    decode_branch_ref(&raw)
}

pub(in crate::branch) fn read_internal_state_tx(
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

pub(in crate::branch) fn read_main_last_write_gen_tx(tx: &mut Transaction<'_>) -> Result<u64> {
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
