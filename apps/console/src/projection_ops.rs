#![forbid(unsafe_code)]
//! Admin & tenant-scoped unified projection catalog service for `gamja-console`.
//!
//! Forwards all projection operations directly to `gamja-agent`'s live
//! `pool::projection::ProjectionStore` over [`contracts::projection::PROJECTION_STATE_NS`]
//! (`__gamja_projection`), or fails closed via [`UnavailableProjectionBackend`] when no
//! durable agent state store is configured.

use crate::shared::controller_unavailable;
use contracts::{
    StateStore,
    projection::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, PROJECTION_KEY_CREATE,
        PROJECTION_KEY_DELETE_ID_PREFIX, PROJECTION_KEY_GET_PREFIX, PROJECTION_KEY_LIST,
        ProjectionId, ProjectionMode, ProjectionRbacScope, ProjectionRef,
    },
};
use model::{Error, Result};
use std::sync::Arc;
use transport::PooledStateClient;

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
    fn list_projections(&self) -> Result<Vec<ProjectionRef>>;
    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef>;
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef>;
    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()>;
}

/// Durable `StateStore`-backed client forwarding to `gamja-agent`'s `__gamja_projection`.
pub(crate) struct StateStoreProjectionBackend {
    state: Arc<dyn StateStore>,
}

impl StateStoreProjectionBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }
}

impl ProjectionBackend for StateStoreProjectionBackend {
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        let raw = self
            .state
            .load(PROJECTION_KEY_LIST)?
            .ok_or_else(|| Error::backend_message("empty response from __gamja_projection list"))?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_projection list JSON".into()))
    }

    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        let Some(raw) = self
            .state
            .load(&format!("{PROJECTION_KEY_GET_PREFIX}{id}"))?
        else {
            return Err(Error::NotFound);
        };
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_projection get JSON".into()))
    }

    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let encoded = serde_json::to_vec(req).map_err(Error::backend)?;
        self.state.save(PROJECTION_KEY_CREATE, &encoded)?;
        self.get_projection(&req.spec.projection_id)
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.state.remove(&format!(
            "{PROJECTION_KEY_DELETE_ID_PREFIX}{}",
            req.projection_id
        ))
    }
}

/// Fail-closed projection catalog backend used when no durable `StateStore` is configured.
#[derive(Default)]
pub(crate) struct UnavailableProjectionBackend;

impl ProjectionBackend for UnavailableProjectionBackend {
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Err(controller_unavailable())
    }

    fn get_projection(&self, _id: &ProjectionId) -> Result<ProjectionRef> {
        Err(controller_unavailable())
    }

    fn create_projection(&self, _req: &CreateProjectionReq) -> Result<ProjectionRef> {
        Err(controller_unavailable())
    }

    fn delete_projection(&self, _req: &DeleteProjectionReq) -> Result<()> {
        Err(controller_unavailable())
    }
}

/// Test-only in-memory unified projection catalog backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryProjectionBackend {
    projections: parking_lot::Mutex<std::collections::BTreeMap<String, ProjectionRef>>,
}

#[cfg(test)]
impl ProjectionBackend for InMemoryProjectionBackend {
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self.projections.lock().values().cloned().collect())
    }

    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        self.projections
            .lock()
            .get(id.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let mut guard = self.projections.lock();
        if guard.contains_key(req.spec.projection_id.as_str()) {
            return Err(Error::Conflict(
                format!("projection '{}' already exists", req.spec.projection_id).into(),
            ));
        }
        let mut dirs = std::collections::BTreeSet::new();
        let mut total_bytes = 0u64;
        for entry in &req.spec.entries {
            let segments = contracts::projection::normalize_relative_path(&entry.logical_path)?;
            let mut prefix = String::new();
            for seg in &segments[..segments.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                dirs.insert(prefix.clone());
            }
            total_bytes =
                total_bytes
                    .checked_add(entry.size_bytes)
                    .ok_or(Error::InvalidArgument(
                        "projection total_bytes overflow".into(),
                    ))?;
        }
        let proj = ProjectionRef {
            projection_id: req.spec.projection_id.clone(),
            export_path: req.spec.export_path.clone(),
            source: req.spec.source.clone(),
            mode: req.spec.mode.clone(),
            rbac: req.spec.rbac.clone(),
            file_count: req.spec.entries.len() as u64,
            dir_count: 1u64.saturating_add(dirs.len() as u64),
            total_bytes,
            copied_bytes: 0,
            created_at_ms: crate::shared::now_ms(),
        };
        guard.insert(proj.projection_id.as_str().to_owned(), proj.clone());
        Ok(proj)
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.projections
            .lock()
            .remove(req.projection_id.as_str())
            .map(|_| ())
            .ok_or(Error::NotFound)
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

    pub fn list_projections(&self, source_kind: Option<&str>) -> Result<Vec<ProjectionRef>> {
        let list = self.backend.list_projections()?;
        Ok(list
            .into_iter()
            .filter(|p| source_kind.is_none_or(|kind| p.source.kind_str() == kind))
            .collect())
    }

    pub fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        self.backend.get_projection(id)
    }

    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        self.backend.create_projection(req)
    }

    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.backend.delete_projection(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
    use contracts::{StateMutation, StatePage, StateValue, state::RecordVisit};
    use http::StatusCode;

    struct RpcMockProjectionState {
        inner: InMemoryProjectionBackend,
    }

    impl StateStore for RpcMockProjectionState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            fn enc<T: serde::Serialize>(v: &T) -> Result<Option<StateValue>> {
                Ok(Some(StateValue::from(
                    serde_json::to_vec(v).map_err(Error::backend)?,
                )))
            }
            if key == PROJECTION_KEY_LIST {
                return enc(&self.inner.list_projections()?);
            }
            if let Some(raw_id) = key.strip_prefix(PROJECTION_KEY_GET_PREFIX) {
                return match self.inner.get_projection(&ProjectionId::parse(raw_id)?) {
                    Ok(p) => enc(&p),
                    Err(Error::NotFound) => Ok(None),
                    Err(e) => Err(e),
                };
            }
            Err(Error::InvalidArgument("unsupported key".into()))
        }

        fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
            Ok(())
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            if key == PROJECTION_KEY_CREATE {
                let req: CreateProjectionReq =
                    serde_json::from_slice(bytes).map_err(Error::backend)?;
                let _ = self.inner.create_projection(&req)?;
                return Ok(());
            }
            Err(Error::InvalidArgument("unsupported save key".into()))
        }

        fn remove(&self, key: &str) -> Result<()> {
            let raw_id = key
                .strip_prefix(PROJECTION_KEY_DELETE_ID_PREFIX)
                .ok_or(Error::InvalidArgument("bad remove key".into()))?;
            self.inner.delete_projection(&DeleteProjectionReq {
                projection_id: ProjectionId::parse(raw_id)?,
            })
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
            Err(Error::InvalidArgument("apply unsupported".into()))
        }
    }

    #[test]
    fn projection_catalog_forwards_over_state_store_and_fails_closed() -> Result<()> {
        let failing =
            ProjectionCatalogService::with_store(Some(Arc::new(TestStateStore::failing())));
        let id = ProjectionId::parse("proj-fail-1")?;
        let (create_req, _) = parse_create_projection_payload(
            br#"{"projection_id":"proj-fail-1","export_path":"/s3/fail","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}"#,
            "alice",
        )?;
        assert!(failing.list_projections(None).is_err());
        assert!(failing.create_projection(&create_req).is_err());
        assert!(
            failing
                .delete_projection(&DeleteProjectionReq {
                    projection_id: id.clone(),
                })
                .is_err()
        );

        for svc in [
            ProjectionCatalogService::with_store(Some(Arc::new(RpcMockProjectionState {
                inner: InMemoryProjectionBackend::default(),
            }))),
            ProjectionCatalogService::with_backend(Arc::new(InMemoryProjectionBackend::default())),
        ] {
            let created = svc.create_projection(&create_req)?;
            assert_eq!(created.copied_bytes, 0);
            assert_eq!(svc.list_projections(Some("s3_bucket"))?.len(), 1);
            assert_eq!(svc.get_projection(&id)?, created);
            svc.delete_projection(&DeleteProjectionReq {
                projection_id: id.clone(),
            })?;
            assert!(svc.list_projections(None)?.is_empty());
        }

        let unavail = ProjectionCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(unavail.list_projections(None).unwrap_err()));
        assert!(is_503(unavail.create_projection(&create_req).unwrap_err()));
        assert!(is_503(
            unavail
                .delete_projection(&DeleteProjectionReq { projection_id: id })
                .unwrap_err()
        ));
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
