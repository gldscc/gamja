#![forbid(unsafe_code)]
//! Read-only branch catalog queries and `as_of` snapshot/transaction helpers.

use super::BranchStore;
use crate::SCAN_PAGE;
use branch::{
    codec::{State, decode_ref},
    keys,
    view::{get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus};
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
    if !snap.may_contain_prefix(keys::META) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::META, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(keys::META) {
                return Ok(out);
            }
            let item = decode_ref(value)?;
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

pub(in crate::branch) fn read_internal_state_snap(
    snap: &Snapshot,
    branch_id: &BranchId,
    base_generation: u64,
) -> Result<State> {
    if let Some(state) = snap.get_with(&keys::branch_state_key(branch_id), State::decode)? {
        return Ok(state);
    }
    if let Some(Some(state)) = snap.get_with(
        &keys::branch_pin_key(base_generation, branch_id),
        State::decode_pin,
    )? {
        return Ok(state);
    }
    Ok(State::default())
}

pub(in crate::branch) fn read_main_last_write_gen_snap(snap: &Snapshot) -> Result<u64> {
    match snap.get(keys::MAIN_LAST_GEN)? {
        Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw),
        Some(_) => Err(Error::Corruption("invalid main last_write_gen".into())),
        None => Ok(0),
    }
}

pub(super) fn has_any_branch_pins_tx(tx: &mut Transaction<'_>) -> Result<bool> {
    let scan = tx.scan(Some(keys::PIN), 1)?;
    Ok(scan
        .entries
        .first()
        .is_some_and(|(k, _)| k.starts_with(keys::PIN)))
}

pub(super) fn has_any_branch_pins_snap(snap: &Snapshot) -> Result<bool> {
    if !snap.may_contain_prefix(keys::PIN) {
        return Ok(false);
    }
    let page = snap.scan_prefix(keys::PIN, None, 1)?;
    Ok(!page.entries.is_empty())
}

pub(in crate::branch) fn has_active_child_branch_snap(
    snap: &Snapshot,
    parent_id: &BranchId,
) -> Result<bool> {
    if !snap.may_contain_prefix(keys::META) {
        return Ok(false);
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::META, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            return Ok(false);
        }
        for (key, value) in &page.entries {
            if !key.starts_with(keys::META) {
                return Ok(false);
            }
            let item = decode_ref(value)?;
            if item.status == BranchStatus::Active && item.parent_branch.as_ref() == Some(parent_id)
            {
                return Ok(true);
            }
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            return Ok(false);
        }
    }
}
