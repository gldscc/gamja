#![forbid(unsafe_code)]
//! Admin & tenant-scoped unified projection catalog service for `gamja-console`.
//!
//! Delegates persistence through `ProjectionBackend` (`StateStoreProjectionBackend`
//! for cluster durable storage vs fail-closed `UnavailableProjectionBackend` when no
//! durable state store is configured).

use crate::{
    encode_hex,
    shared::{controller_unavailable, now_ms, state_store::load_state_entries},
};
use contracts::{
    StateStore,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionRef, normalize_relative_path,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::PooledStateClient;

const MAX_PROJECTIONS: usize = 4096;
const STATE_META_PREFIX: &str = "proj/meta/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredConsoleProjection {
    pub projection: ProjectionRef,
    pub owner: String,
}

fn default_projection_rbac(default_owner: &str) -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: default_owner.to_owned(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    }
}

/// Parses either a canonical [`CreateProjectionReq`] (`{"spec": MountProjectionSpec}`)
/// or a flat [`MountProjectionSpec`] payload (with optional `mode`/`rbac` defaults)
/// directly into `(CreateProjectionReq, explicit_rbac)`.
pub(crate) fn parse_create_projection_payload(
    body_bytes: &[u8],
    default_owner: &str,
) -> Result<(CreateProjectionReq, bool)> {
    let raw: serde_json::Value = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
    let serde_json::Value::Object(mut map) = raw else {
        return Err(Error::InvalidArgument(
            "invalid projection create JSON payload".into(),
        ));
    };
    if map.contains_key("spec") {
        let req: CreateProjectionReq = serde_json::from_value(serde_json::Value::Object(map))
            .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
        req.validate()?;
        return Ok((req, true));
    }
    let explicit_rbac = matches!(map.get("rbac"), Some(v) if !v.is_null());
    if !explicit_rbac {
        map.insert(
            "rbac".to_owned(),
            serde_json::to_value(default_projection_rbac(default_owner)).map_err(Error::backend)?,
        );
    }
    if !map.contains_key("mode") {
        map.insert(
            "mode".to_owned(),
            serde_json::to_value(ProjectionMode::default()).map_err(Error::backend)?,
        );
    }
    let spec: MountProjectionSpec = serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
    let req = CreateProjectionReq::new(spec);
    req.validate()?;
    Ok((req, explicit_rbac))
}

/// Persistence port for [`ProjectionCatalogService`].
pub(crate) trait ProjectionBackend: Send + Sync {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>>;
    fn persist_projection(&self, rec: &StoredConsoleProjection) -> Result<()>;
    fn remove_projection(&self, id: &ProjectionId) -> Result<()>;
}

/// Durable `StateStore`-backed unified projection catalog backend.
pub(crate) struct StateStoreProjectionBackend {
    state: Arc<dyn StateStore>,
}

impl StateStoreProjectionBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }

    fn meta_key(id: &ProjectionId) -> String {
        format!("{STATE_META_PREFIX}{}", encode_hex(id.as_bytes()))
    }
}

impl ProjectionBackend for StateStoreProjectionBackend {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>> {
        let mut out = BTreeMap::new();
        load_state_entries(
            Some(self.state.as_ref()),
            STATE_META_PREFIX,
            32,
            |_, raw| {
                if let Ok(rec) = serde_json::from_slice::<StoredConsoleProjection>(raw) {
                    out.insert(rec.projection.projection_id.as_str().to_owned(), rec);
                }
            },
        );
        Ok(out)
    }

    fn persist_projection(&self, rec: &StoredConsoleProjection) -> Result<()> {
        let encoded = serde_json::to_vec(rec).map_err(Error::backend)?;
        self.state
            .save(&Self::meta_key(&rec.projection.projection_id), &encoded)
    }

    fn remove_projection(&self, id: &ProjectionId) -> Result<()> {
        self.state.remove(&Self::meta_key(id))
    }
}

/// Fail-closed projection catalog backend used when no durable `StateStore` is configured.
#[derive(Default)]
pub(crate) struct UnavailableProjectionBackend;

impl ProjectionBackend for UnavailableProjectionBackend {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>> {
        Err(controller_unavailable())
    }

    fn persist_projection(&self, _rec: &StoredConsoleProjection) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_projection(&self, _id: &ProjectionId) -> Result<()> {
        Err(controller_unavailable())
    }
}

/// Test-only in-memory unified projection catalog backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryProjectionBackend {
    projections: parking_lot::Mutex<BTreeMap<String, StoredConsoleProjection>>,
}

#[cfg(test)]
impl ProjectionBackend for InMemoryProjectionBackend {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>> {
        Ok(self.projections.lock().clone())
    }

    fn persist_projection(&self, rec: &StoredConsoleProjection) -> Result<()> {
        let mut guard = self.projections.lock();
        guard.insert(
            rec.projection.projection_id.as_str().to_owned(),
            rec.clone(),
        );
        Ok(())
    }

    fn remove_projection(&self, id: &ProjectionId) -> Result<()> {
        let mut guard = self.projections.lock();
        guard.remove(id.as_str());
        Ok(())
    }
}

pub struct ProjectionCatalogService {
    backend: Arc<dyn ProjectionBackend>,
}

impl ProjectionCatalogService {
    pub fn new(state: Option<PooledStateClient>) -> Self {
        Self::with_store(state.map(|s| Arc::new(s) as Arc<dyn StateStore>))
    }

    pub fn with_store(state: Option<Arc<dyn StateStore>>) -> Self {
        let backend: Arc<dyn ProjectionBackend> = match state {
            Some(store) => Arc::new(StateStoreProjectionBackend::new(store)),
            None => Arc::new(UnavailableProjectionBackend),
        };
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn ProjectionBackend>) -> Self {
        Self { backend }
    }

    pub(crate) fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleProjection>> {
        self.backend.load_all()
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
            return Err(Error::Conflict(
                format!("projection '{}' already exists", req.spec.projection_id).into(),
            ));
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
        self.backend.persist_projection(&rec)?;
        Ok(projection)
    }

    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        let records = self.load_all()?;
        if !records.contains_key(req.projection_id.as_str()) {
            return Err(Error::NotFound);
        }
        self.backend.remove_projection(&req.projection_id)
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
            .ok_or(Error::InvalidArgument(
                "projection total_bytes overflow".into(),
            ))?;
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
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
    use http::StatusCode;

    #[test]
    fn persist_and_remove_projection_propagate_state_errors_and_roundtrip_backends() -> Result<()> {
        let svc = ProjectionCatalogService::with_store(Some(Arc::new(TestStateStore::failing())));
        let id = ProjectionId::parse("proj-fail-1")?;
        let rec: StoredConsoleProjection = serde_json::from_str(r#"{"projection":{"projection_id":"proj-fail-1","export_path":"/proj-fail-1","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""},"mode":{"kind":"read_only"},"rbac":{"owner_principal":"alice","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true},"file_count":0,"dir_count":1,"total_bytes":0,"copied_bytes":0,"created_at_ms":1},"owner":"alice"}"#).unwrap();
        assert!(svc.backend.persist_projection(&rec).is_err() && svc.load_all()?.is_empty());
        assert!(svc.backend.remove_projection(&id).is_err());

        for svc in [
            ProjectionCatalogService::with_store(Some(Arc::new(TestStateStore::mem()))),
            ProjectionCatalogService::with_backend(Arc::new(InMemoryProjectionBackend::default())),
        ] {
            svc.backend.persist_projection(&rec)?;
            assert_eq!(svc.list_projections(Some("s3_bucket"))?.len(), 1);
            svc.delete_projection(&DeleteProjectionReq {
                projection_id: id.clone(),
            })?;
            assert!(svc.load_all()?.is_empty());
        }

        let unavail = ProjectionCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let (create_req, _) = parse_create_projection_payload(
            br#"{"projection_id":"proj-no-store","export_path":"/s3/no-store","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}"#,
            "alice",
        )?;
        assert!(is_503(unavail.list_projections(None).unwrap_err()));
        assert!(is_503(
            unavail.create_projection(&create_req, "alice").unwrap_err()
        ));
        assert!(is_503(
            unavail
                .delete_projection(&DeleteProjectionReq {
                    projection_id: id.clone(),
                })
                .unwrap_err()
        ));
        assert!(is_503(
            unavail.backend.persist_projection(&rec).unwrap_err()
        ));
        assert!(is_503(unavail.backend.remove_projection(&id).unwrap_err()));
        Ok(())
    }

    #[test]
    fn parse_create_projection_payload_accepts_flat_and_canonical_mount_specs() -> Result<()> {
        // Dashboard Web `CreateProjectionRequest` flat payload (explicit mode, omitted rbac).
        let (web_req, web_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-s3-lake","export_path":"/s3/lake","source":{"kind":"s3_bucket","bucket":"lake","prefix":"ml/"},"mode":{"kind":"read_only"}}"#,
            "alice",
        )?;
        assert!(!web_explicit);
        assert_eq!(web_req.spec.projection_id.as_str(), "proj-s3-lake");
        assert_eq!(web_req.spec.rbac.owner_principal, "alice");
        assert!(web_req.spec.rbac.read_only_for_non_owners);
        assert!(web_req.spec.mode.is_read_only());

        // Minimal flat payload omitting both mode and rbac defaults to ReadOnly + owner rbac.
        let (min_req, min_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-min","export_path":"/s3/min","source":{"kind":"s3_bucket","bucket":"min","prefix":""}}"#,
            "bob",
        )?;
        assert!(!min_explicit);
        assert!(min_req.spec.mode.is_read_only());
        assert_eq!(min_req.spec.rbac.owner_principal, "bob");

        // Flat payload with explicit rbac preserves explicit_rbac = true.
        let (rbac_req, rbac_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-rbac","export_path":"/s3/r","source":{"kind":"s3_bucket","bucket":"r","prefix":""},"rbac":{"owner_principal":"carol","allowed_principals":["dave"],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true}}"#,
            "bob",
        )?;
        assert!(rbac_explicit);
        assert_eq!(rbac_req.spec.rbac.owner_principal, "carol");

        // Flat payload with `"rbac": null` falls back to default owner rbac with explicit_rbac = false.
        let (null_rbac_req, null_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-null-rbac","export_path":"/s3/n","source":{"kind":"s3_bucket","bucket":"n","prefix":""},"rbac":null}"#,
            "eve",
        )?;
        assert!(!null_explicit);
        assert_eq!(null_rbac_req.spec.rbac.owner_principal, "eve");

        // Canonical `CreateProjectionReq` wrapper round-trips cleanly.
        let canonical_bytes = serde_json::to_vec(&web_req).unwrap();
        let (canon_req, canon_explicit) = parse_create_projection_payload(&canonical_bytes, "zoe")?;
        assert!(canon_explicit);
        assert_eq!(canon_req, web_req);

        // Unknown fields must still be rejected by `MountProjectionSpec`'s `deny_unknown_fields`.
        assert!(
            parse_create_projection_payload(
                br#"{"projection_id":"proj-bad","export_path":"/s3/bad","source":{"kind":"s3_bucket","bucket":"b","prefix":""},"unexpected":1}"#,
                "alice",
            )
            .is_err()
        );
        // Non-object JSON must be rejected.
        assert!(parse_create_projection_payload(br#"[]"#, "alice").is_err());
        Ok(())
    }
}
