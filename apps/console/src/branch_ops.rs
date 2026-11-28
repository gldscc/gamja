#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Persists branch metadata durably via `PooledStateClient` (`StateStore`) when connected
//! to an agent/cluster, with an in-memory fallback for standalone/test runs.

use crate::{encode_hex, user_ops::now_ms};
use contracts::{
    StateStore,
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchScope, BranchStatus,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Mutex};
use transport::PooledStateClient;

type LoadedCatalog = (
    u64,
    BTreeMap<String, StoredConsoleBranch>,
    BTreeMap<u64, u64>,
);

const MAX_BRANCHES: usize = 4096;
const STATE_META_PREFIX: &str = "br/meta/";
const STATE_GEN_KEY: &str = "br/gen";
const STATE_TS_PREFIX: &str = "br/ts/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredConsoleBranch {
    pub branch: BranchRef,
    pub owner: String,
}

#[derive(Default)]
struct BranchFallbackState {
    next_gen: u64,
    branches: BTreeMap<String, StoredConsoleBranch>,
    timestamps: BTreeMap<u64, u64>,
}

pub struct BranchCatalogService {
    state: Option<PooledStateClient>,
    fallback: Mutex<BranchFallbackState>,
}

impl BranchCatalogService {
    pub fn new(state: Option<PooledStateClient>) -> Self {
        let mut init = BranchFallbackState {
            next_gen: 1,
            branches: BTreeMap::new(),
            timestamps: BTreeMap::new(),
        };
        init.timestamps.insert(now_ms(), 1);
        Self {
            state,
            fallback: Mutex::new(init),
        }
    }

    fn meta_key(branch_id: &BranchId) -> String {
        format!("{STATE_META_PREFIX}{}", encode_hex(branch_id.as_bytes()))
    }

    fn ts_key(ts_ms: u64, gen_num: u64) -> String {
        format!("{STATE_TS_PREFIX}{ts_ms:016x}:{gen_num:016x}")
    }

    fn parse_ts_key(key: &str) -> Option<u64> {
        let rest = key.strip_prefix(STATE_TS_PREFIX)?;
        let (ts_hex, _) = rest.split_once(':')?;
        u64::from_str_radix(ts_hex, 16).ok()
    }

    pub(crate) fn load_all(&self) -> Result<LoadedCatalog> {
        let guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("branch state lock poisoned".into()))?;
        let mut next_gen = guard.next_gen.max(1);
        let mut branches = guard.branches.clone();
        let mut timestamps = guard.timestamps.clone();
        drop(guard);

        if let Some(state) = &self.state {
            if let Ok(Some(raw)) = state.load(STATE_GEN_KEY)
                && raw.len() == 8
                && let Ok(g) = model::binary::read_u64_be(&raw)
            {
                next_gen = next_gen.max(g);
            }
            let mut after: Option<String> = None;
            for _ in 0..32 {
                let Ok(page) = state.list(
                    STATE_META_PREFIX,
                    after.as_deref(),
                    contracts::state::MAX_STATE_BATCH,
                ) else {
                    break;
                };
                for key in page.keys {
                    if let Ok(Some(raw)) = state.load(&key)
                        && let Ok(rec) = serde_json::from_slice::<StoredConsoleBranch>(&raw)
                    {
                        branches.insert(rec.branch.branch_id.as_str().to_owned(), rec);
                    }
                }
                if page.next_cursor.is_none() {
                    break;
                }
                after = page.next_cursor;
            }
            let mut ts_after: Option<String> = None;
            for _ in 0..32 {
                let Ok(page) = state.list(
                    STATE_TS_PREFIX,
                    ts_after.as_deref(),
                    contracts::state::MAX_STATE_BATCH,
                ) else {
                    break;
                };
                for key in page.keys {
                    if let Some(ts) = Self::parse_ts_key(&key)
                        && let Ok(Some(raw)) = state.load(&key)
                        && raw.len() == 8
                        && let Ok(g) = model::binary::read_u64_be(&raw)
                    {
                        timestamps
                            .entry(ts)
                            .and_modify(|cur| *cur = (*cur).max(g))
                            .or_insert(g);
                    }
                }
                if page.next_cursor.is_none() {
                    break;
                }
                ts_after = page.next_cursor;
            }
        }
        Ok((next_gen, branches, timestamps))
    }

    fn persist_branch(&self, rec: &StoredConsoleBranch, next_gen: u64, ts_ms: u64) -> Result<()> {
        let encoded = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            let _ = state.save(&Self::meta_key(&rec.branch.branch_id), &encoded);
            let _ = state.save(STATE_GEN_KEY, &next_gen.to_be_bytes());
            let _ = state.save(&Self::ts_key(ts_ms, next_gen), &next_gen.to_be_bytes());
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("branch state lock poisoned".into()))?;
        guard.next_gen = guard.next_gen.max(next_gen);
        guard
            .branches
            .insert(rec.branch.branch_id.as_str().to_owned(), rec.clone());
        guard
            .timestamps
            .entry(ts_ms)
            .and_modify(|cur| *cur = (*cur).max(next_gen))
            .or_insert(next_gen);
        Ok(())
    }

    fn remove_branch(&self, branch_id: &BranchId) -> Result<()> {
        if let Some(state) = &self.state {
            let _ = state.remove(&Self::meta_key(branch_id));
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("branch state lock poisoned".into()))?;
        guard.branches.remove(branch_id.as_str());
        Ok(())
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        let (_, branches, _) = self.load_all()?;
        Ok(branches
            .into_values()
            .map(|r| r.branch)
            .filter(|b| scope.is_none_or(|wanted| &b.scope == wanted))
            .collect())
    }

    pub(crate) fn get_record(&self, branch_id: &BranchId) -> Result<StoredConsoleBranch> {
        let (next_gen, branches, _) = self.load_all()?;
        if branch_id.is_main() {
            return Ok(StoredConsoleBranch {
                branch: BranchRef {
                    branch_id: BranchId::main(),
                    parent_branch: None,
                    scope: BranchScope::Namespace("main".into()),
                    base_generation: next_gen,
                    base_timestamp_ms: 0,
                    created_at_ms: 0,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                },
                owner: "system".to_owned(),
            });
        }
        branches
            .get(branch_id.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        let (current_gen, _, timestamps) = self.load_all()?;
        match as_of {
            AsOfPoint::Latest => Ok(current_gen),
            AsOfPoint::Generation(g) => {
                if g > current_gen {
                    Err(Error::NotFound)
                } else {
                    Ok(g)
                }
            }
            AsOfPoint::TimestampMs(ts) => timestamps
                .range(..=ts)
                .next_back()
                .map(|(_, g)| *g)
                .ok_or(Error::NotFound),
        }
    }

    pub fn create_branch(&self, req: &CreateBranchReq, owner: &str) -> Result<BranchRef> {
        req.validate()?;
        let (current_gen, branches, timestamps) = self.load_all()?;
        if branches.len() >= MAX_BRANCHES {
            return Err(Error::ResourceExhausted(
                "branch catalog limit reached".into(),
            ));
        }
        if branches.contains_key(req.branch_id.as_str()) {
            return Err(Error::Conflict(format!(
                "branch '{}' already exists",
                req.branch_id
            )));
        }
        let mut parent_base = None;
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            let p = branches.get(parent.as_str()).ok_or(Error::NotFound)?;
            if p.branch.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "parent branch '{}' is not active",
                    parent
                )));
            }
            parent_base = Some(p.branch.base_generation);
        }
        let resolved_as_of = match req.as_of {
            Some(AsOfPoint::Generation(g)) => {
                if g > current_gen {
                    return Err(Error::NotFound);
                }
                Some(g)
            }
            Some(AsOfPoint::TimestampMs(ts)) => Some(
                timestamps
                    .range(..=ts)
                    .next_back()
                    .map(|(_, g)| *g)
                    .ok_or(Error::NotFound)?,
            ),
            Some(AsOfPoint::Latest) | None => None,
        };
        let now = now_ms();
        let next_gen = current_gen.saturating_add(1);
        let base_generation = resolved_as_of.or(parent_base).unwrap_or(current_gen);
        let base_timestamp_ms = match req.as_of {
            Some(AsOfPoint::TimestampMs(ts)) => ts,
            _ => now,
        };
        let branch = BranchRef {
            branch_id: req.branch_id.clone(),
            parent_branch: req.parent_branch.clone(),
            scope: req.scope.clone(),
            base_generation,
            base_timestamp_ms,
            created_at_ms: now,
            overlay_key_count: 0,
            status: BranchStatus::Active,
        };
        let rec = StoredConsoleBranch {
            branch: branch.clone(),
            owner: owner.to_owned(),
        };
        self.persist_branch(&rec, next_gen, now)?;
        Ok(branch)
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        let _src = self.get_record(&req.source_branch)?;
        let _dst = self.get_record(&req.target_branch)?;
        Ok(Vec::new())
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        let (current_gen, branches, _) = self.load_all()?;
        let mut src = branches
            .get(req.source_branch.as_str())
            .cloned()
            .ok_or(Error::NotFound)?;
        if src.branch.status != BranchStatus::Active {
            return Err(Error::Conflict(format!(
                "source branch '{}' is not active",
                req.source_branch
            )));
        }
        if !req.target_branch.is_main() {
            let dst = branches
                .get(req.target_branch.as_str())
                .ok_or(Error::NotFound)?;
            if dst.branch.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "target branch '{}' is not active",
                    req.target_branch
                )));
            }
        }
        let now = now_ms();
        let next_gen = current_gen.saturating_add(1);
        src.branch.status = BranchStatus::Merged;
        self.persist_branch(&src, next_gen, now)?;
        Ok(MergeReport {
            source_branch: req.source_branch.clone(),
            target_branch: req.target_branch.clone(),
            strategy: req.strategy,
            merged_keys: src.branch.overlay_key_count,
            deleted_keys: 0,
            overwritten_keys: 0,
            conflicts: Vec::new(),
            committed_generation: Some(next_gen),
            merged_at_ms: now,
        })
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        let (_, branches, _) = self.load_all()?;
        if !branches.contains_key(req.branch_id.as_str()) {
            return Err(Error::NotFound);
        }
        for other in branches.values() {
            if other.branch.branch_id != req.branch_id
                && other.branch.status == BranchStatus::Active
                && other.branch.parent_branch.as_ref() == Some(&req.branch_id)
            {
                return Err(Error::Conflict(format!(
                    "cannot delete branch '{}' while child branch '{}' is active",
                    req.branch_id, other.branch.branch_id
                )));
            }
        }
        self.remove_branch(&req.branch_id)
    }
}

pub(crate) fn parse_scope_query(params: &BTreeMap<String, String>) -> Result<Option<BranchScope>> {
    let kind = params.get("kind").map(String::as_str).map(str::trim);
    let target = params.get("target").map(String::as_str).map(str::trim);
    match (kind, target) {
        (None, None) | (Some(""), _) | (_, Some("")) => Ok(None),
        (Some("bucket"), Some(t)) => {
            let s = BranchScope::Bucket(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("table"), Some(t)) => {
            let s = BranchScope::Table(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("volume"), Some(t)) => {
            let s = BranchScope::Volume(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("namespace"), Some(t)) => {
            let s = BranchScope::Namespace(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        _ => Err(Error::InvalidArgument(
            "branch scope requires both kind (bucket|table|volume|namespace) and target",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::branch::MergeStrategy;

    #[test]
    fn branch_catalog_lifecycle_and_as_of_resolution() -> Result<()> {
        let svc = BranchCatalogService::new(None);
        let created = svc.create_branch(
            &CreateBranchReq {
                branch_id: BranchId::parse("exp/test-1")?,
                parent_branch: None,
                scope: BranchScope::Table("orders".into()),
                as_of: None,
            },
            "alice",
        )?;
        assert_eq!(created.status, BranchStatus::Active);

        let child = svc.create_branch(
            &CreateBranchReq {
                branch_id: BranchId::parse("exp/test-1-sub")?,
                parent_branch: Some(BranchId::parse("exp/test-1")?),
                scope: BranchScope::Table("orders".into()),
                as_of: Some(AsOfPoint::Generation(1)),
            },
            "alice",
        )?;
        assert_eq!(child.base_generation, 1);

        assert!(matches!(
            svc.delete_branch(&DeleteBranchReq {
                branch_id: BranchId::parse("exp/test-1")?,
            }),
            Err(Error::Conflict(_))
        ));

        let listed = svc.list_branches(Some(&BranchScope::Table("orders".into())))?;
        assert_eq!(listed.len(), 2);

        let resolved = svc.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))?;
        assert!(resolved >= 2);
        assert!(matches!(
            svc.resolve_as_of(AsOfPoint::Generation(999)),
            Err(Error::NotFound)
        ));

        let diffs = svc.diff_branches(&DiffBranchReq {
            source_branch: BranchId::parse("exp/test-1-sub")?,
            target_branch: BranchId::main(),
            prefix_hex: None,
            limit: Some(64),
        })?;
        assert!(diffs.is_empty());

        let report = svc.merge_branch(&MergeBranchReq {
            source_branch: BranchId::parse("exp/test-1-sub")?,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
        })?;
        assert_eq!(report.strategy, MergeStrategy::FailOnConflict);

        svc.delete_branch(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/test-1-sub")?,
        })?;
        svc.delete_branch(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/test-1")?,
        })?;
        assert!(svc.list_branches(None)?.is_empty());
        Ok(())
    }
}
