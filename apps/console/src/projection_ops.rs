#![forbid(unsafe_code)]
//! Admin & tenant-scoped unified projection catalog service for `gamja-console`.
//!
//! Persists projection metadata durably via `PooledStateClient` (`StateStore`) when connected
//! to an agent/cluster, with an in-memory fallback for standalone/test runs.

use crate::{
    encode_hex,
    shared::{now_ms, state_store::load_state_entries},
};
use contracts::{
    StateStore,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedSourceObject,
        ProjectionId, ProjectionMode, ProjectionRbacScope, ProjectionRef, ProjectionSource,
        normalize_relative_path,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use transport::PooledStateClient;

const MAX_PROJECTIONS: usize = 4096;
const STATE_META_PREFIX: &str = "proj/meta/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredConsoleProjection {
    pub projection: ProjectionRef,
    pub owner: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlatCreateProjectionRequest {
    pub projection_id: ProjectionId,
    pub export_path: String,
    pub source: ProjectionSource,
    #[serde(default)]
    pub mode: ProjectionMode,
    #[serde(default)]
    pub rbac: Option<ProjectionRbacScope>,
    #[serde(default)]
    pub entries: Vec<ProjectedSourceObject>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ProjectionCreatePayload {
    Contract(CreateProjectionReq),
    Flat(FlatCreateProjectionRequest),
}

pub(crate) fn parse_create_projection_payload(
    body_bytes: &[u8],
    default_owner: &str,
) -> Result<(CreateProjectionReq, bool)> {
    let payload: ProjectionCreatePayload = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload"))?;
    match payload {
        ProjectionCreatePayload::Contract(req) => {
            req.validate()?;
            Ok((req, true))
        }
        ProjectionCreatePayload::Flat(flat) => {
            let explicit_rbac = flat.rbac.is_some();
            let rbac = flat.rbac.unwrap_or(ProjectionRbacScope {
                owner_principal: default_owner.to_owned(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            });
            let req = CreateProjectionReq::new(MountProjectionSpec {
                projection_id: flat.projection_id,
                export_path: flat.export_path,
                source: flat.source,
                mode: flat.mode,
                rbac,
                entries: flat.entries,
            });
            req.validate()?;
            Ok((req, explicit_rbac))
        }
    }
}

#[derive(Default)]
struct ProjectionFallbackState {
    projections: BTreeMap<String, StoredConsoleProjection>,
}

pub struct ProjectionCatalogService {
    state: Option<Arc<dyn StateStore>>,
    fallback: Mutex<ProjectionFallbackState>,
}

impl ProjectionCatalogService {
    pub fn new(state: Option<PooledStateClient>) -> Self {
        Self::with_store(state.map(|s| Arc::new(s) as Arc<dyn StateStore>))
    }

    pub fn with_store(state: Option<Arc<dyn StateStore>>) -> Self {
        Self {
            state,
            fallback: Mutex::new(ProjectionFallbackState::default()),
        }
    }

    fn meta_key(id: &ProjectionId) -> String {
        format!("{STATE_META_PREFIX}{}", encode_hex(id.as_bytes()))
    }

    pub(crate) fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>> {
        let mut out = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("projection state lock poisoned".into()))?
            .projections
            .clone();

        load_state_entries(self.state.as_deref(), STATE_META_PREFIX, 32, |_, raw| {
            if let Ok(rec) = serde_json::from_slice::<StoredConsoleProjection>(raw) {
                out.insert(rec.projection.projection_id.as_str().to_owned(), rec);
            }
        });
        Ok(out)
    }

    fn persist_projection(&self, rec: &StoredConsoleProjection) -> Result<()> {
        let encoded = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            state.save(&Self::meta_key(&rec.projection.projection_id), &encoded)?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("projection state lock poisoned".into()))?;
        guard.projections.insert(
            rec.projection.projection_id.as_str().to_owned(),
            rec.clone(),
        );
        Ok(())
    }

    fn remove_projection(&self, id: &ProjectionId) -> Result<()> {
        if let Some(state) = &self.state {
            state.remove(&Self::meta_key(id))?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("projection state lock poisoned".into()))?;
        guard.projections.remove(id.as_str());
        Ok(())
    }

    pub(crate) fn list_records(&self) -> Result<Vec<StoredConsoleProjection>> {
        Ok(self.load_all()?.into_values().collect())
    }

    pub fn list_projections(&self, source_kind: Option<&str>) -> Result<Vec<ProjectionRef>> {
        let records = self.load_all()?;
        Ok(records
            .into_values()
            .map(|r| r.projection)
            .filter(|p| source_kind.is_none_or(|kind| p.source.kind_str() == kind))
            .collect())
    }

    pub(crate) fn get_record(&self, id: &ProjectionId) -> Result<StoredConsoleProjection> {
        let records = self.load_all()?;
        records.get(id.as_str()).cloned().ok_or(Error::NotFound)
    }

    pub fn create_projection(
        &self,
        req: &CreateProjectionReq,
        owner: &str,
    ) -> Result<ProjectionRef> {
        req.validate()?;
        let records = self.load_all()?;
        if records.len() >= MAX_PROJECTIONS {
            return Err(Error::ResourceExhausted(
                "projection catalog limit reached".into(),
            ));
        }
        if records.contains_key(req.spec.projection_id.as_str()) {
            return Err(Error::Conflict(format!(
                "projection '{}' already exists",
                req.spec.projection_id
            )));
        }

        let (file_count, dir_count, total_bytes) = compute_tree_stats(req)?;
        let projection = ProjectionRef {
            projection_id: req.spec.projection_id.clone(),
            export_path: req.spec.export_path.clone(),
            source: req.spec.source.clone(),
            mode: req.spec.mode.clone(),
            rbac: req.spec.rbac.clone(),
            file_count,
            dir_count,
            total_bytes,
            copied_bytes: 0,
            created_at_ms: now_ms(),
        };
        let rec = StoredConsoleProjection {
            projection: projection.clone(),
            owner: owner.to_owned(),
        };
        self.persist_projection(&rec)?;
        Ok(projection)
    }

    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        let records = self.load_all()?;
        if !records.contains_key(req.projection_id.as_str()) {
            return Err(Error::NotFound);
        }
        self.remove_projection(&req.projection_id)
    }
}

fn compute_tree_stats(req: &CreateProjectionReq) -> Result<(u64, u64, u64)> {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes = 0u64;
    for entry in &req.spec.entries {
        let segments = normalize_relative_path(&entry.logical_path)?;
        let mut prefix = String::new();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            dirs.insert(prefix.clone());
        }
        total_bytes = total_bytes
            .checked_add(entry.size_bytes)
            .ok_or(Error::InvalidArgument("projection total_bytes overflow"))?;
    }
    Ok((
        req.spec.entries.len() as u64,
        1u64.saturating_add(dirs.len() as u64),
        total_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{StateMutation, StatePage, StateValue};

    struct FailingStateStore;

    impl StateStore for FailingStateStore {
        fn load(&self, _key: &str) -> Result<Option<StateValue>> {
            Ok(None)
        }

        fn save(&self, _key: &str, _bytes: &[u8]) -> Result<()> {
            Err(Error::Io(std::io::Error::other(
                "injected projection save failure",
            )))
        }

        fn remove(&self, _key: &str) -> Result<()> {
            Err(Error::Io(std::io::Error::other(
                "injected projection remove failure",
            )))
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
            Err(Error::Io(std::io::Error::other("injected apply failure")))
        }
    }

    #[test]
    fn persist_and_remove_projection_propagate_state_errors_without_fallback_mutation() -> Result<()>
    {
        let svc = ProjectionCatalogService::with_store(Some(Arc::new(FailingStateStore)));
        let id = ProjectionId::parse("proj-fail-1")?;
        let rec = StoredConsoleProjection {
            projection: ProjectionRef {
                projection_id: id.clone(),
                export_path: "/proj-fail-1".into(),
                source: ProjectionSource::S3Bucket {
                    bucket: "bucket-a".into(),
                    prefix: "".into(),
                },
                mode: ProjectionMode::ReadOnly,
                rbac: ProjectionRbacScope {
                    owner_principal: "alice".into(),
                    allowed_principals: Vec::new(),
                    allow_read_roles: Vec::new(),
                    allow_write_roles: Vec::new(),
                    read_only_for_non_owners: true,
                },
                file_count: 0,
                dir_count: 1,
                total_bytes: 0,
                copied_bytes: 0,
                created_at_ms: 1,
            },
            owner: "alice".into(),
        };
        assert!(svc.persist_projection(&rec).is_err());
        assert!(svc.fallback.lock().unwrap().projections.is_empty());

        svc.fallback
            .lock()
            .unwrap()
            .projections
            .insert(id.as_str().to_owned(), rec);
        assert!(svc.remove_projection(&id).is_err());
        assert!(
            svc.fallback
                .lock()
                .unwrap()
                .projections
                .contains_key(id.as_str())
        );
        Ok(())
    }
}
