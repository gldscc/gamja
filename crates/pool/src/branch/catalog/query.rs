#![forbid(unsafe_code)]
//! Read-only branch catalog queries and `as_of` snapshot/transaction helpers.

use super::BranchStore;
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
    let mut out = Vec::new();
    crate::scan_prefix_paged(snap, keys::META).visit(|_, value| {
        let item = decode_ref(value)?;
        if scope.is_none_or(|wanted| &item.scope == wanted) {
            out.push(item);
        }
        Ok(())
    })?;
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
    Ok(snap
        .get_with(keys::MAIN_LAST_GEN, |raw| {
            if raw.len() == 8 {
                model::binary::read_u64_be(raw)
            } else {
                Err(Error::Corruption("invalid main last_write_gen".into()))
            }
        })?
        .unwrap_or(0))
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
    let found = crate::scan_prefix_paged(snap, keys::META).visit_until(|_, value| {
        let item = decode_ref(value)?;
        if item.status == BranchStatus::Active && item.parent_branch.as_ref() == Some(parent_id) {
            Ok(std::ops::ControlFlow::Break(()))
        } else {
            Ok(std::ops::ControlFlow::Continue(()))
        }
    })?;
    Ok(found.is_some())
}
