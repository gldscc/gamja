#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Delegates persistence cleanly through `BranchBackend` (`StateStoreBranchBackend`
//! for cluster/agent durable storage vs fail-closed `UnavailableBranchBackend` when
//! no durable state store is configured).

use crate::{
    encode_hex,
    shared::{controller_unavailable, now_ms, state_store::load_state_entries},
};
use contracts::{
    StateCondition, StateMutation, StateStore,
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchScope, BranchStatus,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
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

/// Persistence port for [`BranchCatalogService`].
pub(crate) trait BranchBackend: Send + Sync {
    fn load_all(&self) -> Result<LoadedCatalog>;
    fn persist_branch(&self, rec: &StoredConsoleBranch, next_gen: u64, ts_ms: u64) -> Result<()>;
    fn remove_branch(&self, branch_id: &BranchId) -> Result<()>;
}

/// Durable `StateStore`-backed branch catalog backend.
pub(crate) struct StateStoreBranchBackend {
    state: Arc<dyn StateStore>,
    initial_ts_ms: u64,
}

impl StateStoreBranchBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self {
            state,
            initial_ts_ms: now_ms(),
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
}

impl BranchBackend for StateStoreBranchBackend {
    fn load_all(&self) -> Result<LoadedCatalog> {
        let mut next_gen = 1u64;
        let mut branches = BTreeMap::new();
        let mut timestamps = BTreeMap::from([(self.initial_ts_ms, 1u64)]);

        if let Ok(Some(raw)) = self.state.load(STATE_GEN_KEY)
            && raw.len() == 8
            && let Ok(g) = model::binary::read_u64_be(&raw)
        {
            next_gen = next_gen.max(g);
        }
        load_state_entries(
            Some(self.state.as_ref()),
            STATE_META_PREFIX,
            32,
            |_, raw| {
                if let Ok(rec) = serde_json::from_slice::<StoredConsoleBranch>(raw) {
                    branches.insert(rec.branch.branch_id.as_str().to_owned(), rec);
                }
            },
        );
        load_state_entries(
            Some(self.state.as_ref()),
            STATE_TS_PREFIX,
            32,
            |key, raw| {
                if let Some(ts) = Self::parse_ts_key(key)
                    && raw.len() == 8
                    && let Ok(g) = model::binary::read_u64_be(raw)
                {
                    timestamps
                        .entry(ts)
                        .and_modify(|cur| *cur = (*cur).max(g))
                        .or_insert(g);
                }
            },
        );
        Ok((next_gen, branches, timestamps))
    }

    fn persist_branch(&self, rec: &StoredConsoleBranch, next_gen: u64, ts_ms: u64) -> Result<()> {
        let encoded = serde_json::to_vec(rec).map_err(Error::backend)?;
        let gen_bytes = next_gen.to_be_bytes().to_vec();
        self.state.apply(&[
            StateMutation {
                key: Self::meta_key(&rec.branch.branch_id),
                condition: StateCondition::Any,
                value: Some(encoded),
            },
            StateMutation {
                key: STATE_GEN_KEY.to_owned(),
                condition: StateCondition::Any,
                value: Some(gen_bytes.clone()),
            },
            StateMutation {
                key: Self::ts_key(ts_ms, next_gen),
                condition: StateCondition::Any,
                value: Some(gen_bytes),
            },
        ])
    }

    fn remove_branch(&self, branch_id: &BranchId) -> Result<()> {
        self.state.remove(&Self::meta_key(branch_id))
    }
}

/// Fail-closed branch catalog backend used when no durable `StateStore` is configured.
#[derive(Default)]
pub(crate) struct UnavailableBranchBackend;

impl BranchBackend for UnavailableBranchBackend {
    fn load_all(&self) -> Result<LoadedCatalog> {
        Err(controller_unavailable())
    }

    fn persist_branch(
        &self,
        _rec: &StoredConsoleBranch,
        _next_gen: u64,
        _ts_ms: u64,
    ) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_branch(&self, _branch_id: &BranchId) -> Result<()> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
struct InMemoryBranchState {
    next_gen: u64,
    branches: BTreeMap<String, StoredConsoleBranch>,
    timestamps: BTreeMap<u64, u64>,
}

/// Test-only in-memory branch catalog backend.
#[cfg(test)]
pub(crate) struct InMemoryBranchBackend {
    state: parking_lot::Mutex<InMemoryBranchState>,
}

#[cfg(test)]
impl Default for InMemoryBranchBackend {
    fn default() -> Self {
        let mut timestamps = BTreeMap::new();
        timestamps.insert(now_ms(), 1);
        Self {
            state: parking_lot::Mutex::new(InMemoryBranchState {
                next_gen: 1,
                branches: BTreeMap::new(),
                timestamps,
            }),
        }
    }
}

#[cfg(test)]
impl BranchBackend for InMemoryBranchBackend {
    fn load_all(&self) -> Result<LoadedCatalog> {
        let guard = self.state.lock();
        Ok((
            guard.next_gen.max(1),
            guard.branches.clone(),
            guard.timestamps.clone(),
        ))
    }

    fn persist_branch(&self, rec: &StoredConsoleBranch, next_gen: u64, ts_ms: u64) -> Result<()> {
        let mut guard = self.state.lock();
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
        let mut guard = self.state.lock();
        guard.branches.remove(branch_id.as_str());
        Ok(())
    }
}

pub struct BranchCatalogService {
    backend: Arc<dyn BranchBackend>,
}

impl BranchCatalogService {
    pub fn new(state: Option<PooledStateClient>) -> Self {
        Self::with_store(state.map(|s| Arc::new(s) as Arc<dyn StateStore>))
    }

    pub fn with_store(state: Option<Arc<dyn StateStore>>) -> Self {
        let backend: Arc<dyn BranchBackend> = match state {
            Some(store) => Arc::new(StateStoreBranchBackend::new(store)),
            None => Arc::new(UnavailableBranchBackend),
        };
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn BranchBackend>) -> Self {
        Self { backend }
    }

    pub(crate) fn load_all(&self) -> Result<LoadedCatalog> {
        self.backend.load_all()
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
            return Err(Error::Conflict(
                format!("branch '{}' already exists", req.branch_id).into(),
            ));
        }
        let mut parent_base = None;
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            let p = branches.get(parent.as_str()).ok_or(Error::NotFound)?;
            if p.branch.status != BranchStatus::Active {
                return Err(Error::Conflict(
                    format!("parent branch '{}' is not active", parent).into(),
                ));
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
        self.backend.persist_branch(&rec, next_gen, now)?;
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
            return Err(Error::Conflict(
                format!("source branch '{}' is not active", req.source_branch).into(),
            ));
        }
        if !req.target_branch.is_main() {
            let dst = branches
                .get(req.target_branch.as_str())
                .ok_or(Error::NotFound)?;
            if dst.branch.status != BranchStatus::Active {
                return Err(Error::Conflict(
                    format!("target branch '{}' is not active", req.target_branch).into(),
                ));
            }
        }
        let now = now_ms();
        let next_gen = current_gen.saturating_add(1);
        src.branch.status = BranchStatus::Merged;
        self.backend.persist_branch(&src, next_gen, now)?;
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
                return Err(Error::Conflict(
                    format!(
                        "cannot delete branch '{}' while child branch '{}' is active",
                        req.branch_id, other.branch.branch_id
                    )
                    .into(),
                ));
            }
        }
        self.backend.remove_branch(&req.branch_id)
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
            "branch scope requires both kind (bucket|table|volume|namespace) and target".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
    use contracts::branch::MergeStrategy;
    use http::StatusCode;

    #[test]
    fn persist_remove_and_lifecycle_branch_catalog() -> Result<()> {
        let mk = |id: &str| -> StoredConsoleBranch {
            serde_json::from_str(&format!(r#"{{"branch":{{"branch_id":"{id}","parent_branch":null,"scope":{{"kind":"table","target":"orders"}},"base_generation":1,"base_timestamp_ms":10,"created_at_ms":10,"overlay_key_count":0,"status":"active"}},"owner":"alice"}}"#)).unwrap()
        };
        for n in [0, 1, 2] {
            let svc = BranchCatalogService::with_store(Some(Arc::new(
                TestStateStore::fail_after_saves(n),
            )));
            assert!(
                svc.backend
                    .persist_branch(&mk("exp/fail-1"), 2, 100)
                    .is_err()
            );
            let (cur_gen, branches, timestamps) = svc.load_all()?;
            assert!(branches.is_empty() && cur_gen == 1 && !timestamps.contains_key(&100));
        }

        let failing_store = Arc::new(TestStateStore::failing());
        let id = BranchId::parse("exp/seeded")?;
        let svc = BranchCatalogService::with_store(Some(failing_store));
        assert!(svc.backend.remove_branch(&id).is_err());

        // Durable StateStore backend round-trips cleanly.
        let durable_svc = BranchCatalogService::with_store(Some(Arc::new(TestStateStore::mem())));
        let created = durable_svc.create_branch(
            &serde_json::from_str(
                r#"{"branch_id":"exp/durable","scope":{"kind":"table","target":"orders"}}"#,
            )
            .unwrap(),
            "alice",
        )?;
        assert_eq!(created.status, BranchStatus::Active);
        assert_eq!(durable_svc.list_branches(None)?.len(), 1);
        durable_svc.delete_branch(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/durable")?,
        })?;
        assert!(durable_svc.list_branches(None)?.is_empty());

        // Test-only in-memory backend lifecycle.
        let svc = BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));
        let c1 = svc.create_branch(
            &serde_json::from_str(
                r#"{"branch_id":"exp/t1","scope":{"kind":"table","target":"orders"}}"#,
            )
            .unwrap(),
            "alice",
        )?;
        let c2 = svc.create_branch(&serde_json::from_str(r#"{"branch_id":"exp/t1-sub","parent_branch":"exp/t1","scope":{"kind":"table","target":"orders"},"as_of":{"kind":"generation","value":1}}"#).unwrap(), "alice")?;
        let del = |s: &str| {
            svc.delete_branch(&DeleteBranchReq {
                branch_id: BranchId::parse(s).unwrap(),
            })
        };
        assert!(
            c1.status == BranchStatus::Active
                && c2.base_generation == 1
                && matches!(del("exp/t1"), Err(Error::Conflict(_)))
                && svc.list_branches(Some(&BranchScope::Table("orders".into())))?.len() == 2
                && svc.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))? >= 2
                && matches!(svc.resolve_as_of(AsOfPoint::Generation(999)), Err(Error::NotFound))
                && svc.diff_branches(&serde_json::from_str(r#"{"source_branch":"exp/t1-sub","target_branch":"main","limit":64}"#).unwrap())?.is_empty()
                && svc.merge_branch(&serde_json::from_str(r#"{"source_branch":"exp/t1-sub","target_branch":"main","strategy":"fail_on_conflict"}"#).unwrap())?.strategy == MergeStrategy::FailOnConflict
        );
        del("exp/t1-sub")?;
        del("exp/t1")?;
        assert!(svc.list_branches(None)?.is_empty());

        // Missing store fails closed with 503.
        let unavail = BranchCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let create_req: CreateBranchReq = serde_json::from_str(
            r#"{"branch_id":"exp/no-store","scope":{"kind":"table","target":"orders"}}"#,
        )
        .unwrap();
        assert!(is_503(unavail.list_branches(None).unwrap_err()));
        assert!(is_503(
            unavail.create_branch(&create_req, "alice").unwrap_err()
        ));
        assert!(is_503(
            unavail
                .delete_branch(&DeleteBranchReq {
                    branch_id: BranchId::parse("exp/no-store")?,
                })
                .unwrap_err()
        ));
        assert!(is_503(
            unavail
                .backend
                .persist_branch(&mk("exp/no-store"), 2, 100)
                .unwrap_err()
        ));
        assert!(is_503(unavail.backend.remove_branch(&id).unwrap_err()));
        Ok(())
    }
}
