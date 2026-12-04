#![forbid(unsafe_code)]
//! `StateStore` adapter exposing `pool::projection::ProjectionStore` over
//! `__gamja_projection` (`contracts::projection::PROJECTION_STATE_NS`).

use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    projection::{
        CreateProjectionReq, DeleteProjectionReq, PROJECTION_KEY_CREATE, PROJECTION_KEY_DELETE,
        PROJECTION_KEY_DELETE_ID_PREFIX, PROJECTION_KEY_GET_PREFIX, PROJECTION_KEY_LIST,
        ProjectionId,
    },
    state::RecordVisit,
};
use model::{Error, Result};
use pool::projection::ProjectionStore;

/// [`StateStore`] adapter exposing live [`pool::projection::ProjectionStore`] operations over `:7000`.
///
/// `load` and `list` are strictly read-only so read-only mTLS roles (such as `PeerRole::GatewayNfs`)
/// can inspect mounted projections without being able to mutate catalog state.
pub struct ProjectionStateHandler {
    projections: ProjectionStore,
}

impl ProjectionStateHandler {
    pub fn new(projections: ProjectionStore) -> Self {
        Self { projections }
    }

    fn encode_json<T: serde::Serialize>(val: &T) -> Result<Option<StateValue>> {
        let raw = serde_json::to_vec(val).map_err(Error::backend)?;
        Ok(Some(StateValue::from(raw)))
    }
}

impl StateStore for ProjectionStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        if key == PROJECTION_KEY_LIST {
            let list = self.projections.list_projections()?;
            return Self::encode_json(&list);
        }
        if let Some(raw_id) = key.strip_prefix(PROJECTION_KEY_GET_PREFIX) {
            let id = ProjectionId::parse(raw_id)?;
            return match self.projections.get_projection(&id) {
                Ok(proj) => Self::encode_json(&proj),
                Err(Error::NotFound) => Ok(None),
                Err(err) => Err(err),
            };
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_projection load key".into(),
        ))
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            PROJECTION_KEY_CREATE => {
                let req: CreateProjectionReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid __gamja_projection create JSON".into())
                })?;
                let _ = self.projections.create_projection(&req)?;
                Ok(())
            }
            PROJECTION_KEY_DELETE => {
                let req: DeleteProjectionReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid __gamja_projection delete JSON".into())
                })?;
                self.projections.delete_projection(&req)
            }
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_projection save key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        let Some(raw_id) = key.strip_prefix(PROJECTION_KEY_DELETE_ID_PREFIX) else {
            return Err(Error::InvalidArgument(
                "unsupported __gamja_projection remove key".into(),
            ));
        };
        let projection_id = ProjectionId::parse(raw_id)?;
        self.projections
            .delete_projection(&DeleteProjectionReq { projection_id })
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let mut keys: Vec<String> = self
            .projections
            .list_projections()?
            .into_iter()
            .map(|p| format!("{PROJECTION_KEY_GET_PREFIX}{}", p.projection_id))
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .collect();
        keys.sort();
        let next_cursor = if limit > 0 && keys.len() > limit {
            keys.truncate(limit);
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_projection".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::projection::{
        MountProjectionSpec, PROJECTION_STATE_NS, ProjectionMode, ProjectionRbacScope,
        ProjectionRef, ProjectionSource,
    };
    use std::sync::Arc;

    fn open_test_projection_store() -> Result<(tempfile::TempDir, ProjectionStore)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("projection-state.img");
        drop(pool::Pool::create_image(
            &img,
            16 << 20,
            volume::Limits::default(),
        )?);
        let rt =
            pool::approval::Runtime::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let store = rt
            .pool()
            .projection_store()
            .with_clock(Arc::new(|| 1_700_000_000_000));
        Ok((dir, store))
    }

    fn sample_req(id: &str) -> Result<CreateProjectionReq> {
        Ok(CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ProjectionId::parse(id)?,
            export_path: format!("/s3/{id}"),
            source: ProjectionSource::S3Bucket {
                bucket: "lake".into(),
                prefix: "ml/".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        }))
    }

    #[test]
    fn projection_state_handler_persists_in_live_projection_store() -> Result<()> {
        let (_dir, proj_store) = open_test_projection_store()?;
        let handler = ProjectionStateHandler::new(proj_store.clone());

        let req = sample_req("proj-live-1")?;
        handler.save(PROJECTION_KEY_CREATE, &serde_json::to_vec(&req).unwrap())?;

        // Duplicate create fails closed with Conflict.
        assert!(matches!(
            handler.save(PROJECTION_KEY_CREATE, &serde_json::to_vec(&req).unwrap()),
            Err(Error::Conflict(_))
        ));

        // Direct live `pool::projection::ProjectionStore` sees the created projection!
        let direct = proj_store.get_projection(&ProjectionId::parse("proj-live-1")?)?;
        assert_eq!(direct.export_path, "/s3/proj-live-1");
        assert_eq!(direct.copied_bytes, 0);

        // Read back via `load("get/...")`, `load("list")`, and `list(...)`.
        let loaded: ProjectionRef =
            serde_json::from_slice(&handler.load("get/proj-live-1")?.unwrap()).unwrap();
        assert_eq!(loaded, direct);
        let listed: Vec<ProjectionRef> =
            serde_json::from_slice(&handler.load(PROJECTION_KEY_LIST)?.unwrap()).unwrap();
        assert_eq!(listed, vec![direct]);
        assert!(handler.load("get/missing-proj")?.is_none());
        let page = handler.list("get/", None, 10)?;
        assert_eq!(page.keys, vec!["get/proj-live-1"]);

        // Delete via `remove("delete/...")` removes it from live `ProjectionStore`.
        handler.remove("delete/proj-live-1")?;
        assert!(matches!(
            proj_store.get_projection(&ProjectionId::parse("proj-live-1")?),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            handler.remove("delete/proj-live-1"),
            Err(Error::NotFound)
        ));
        Ok(())
    }

    #[test]
    fn projection_state_handler_enforces_mtls_rbac_over_rpc() -> Result<()> {
        use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use transport::{
            ClientConfig, MultiplexServices, ServerConfig, StateClient, StateServices,
            start_multiplex_tls,
        };

        let (_dir, proj_store) = open_test_projection_store()?;
        let handler: Arc<dyn StateStore> = Arc::new(ProjectionStateHandler::new(proj_store));

        let (ca_mat, ca) = CaAuthority::generate("proj-mtls-test", now_secs())?;
        let ca_pem = ca_mat.cert_pem.into_bytes();
        let sign = |serial, role, node_id| -> Result<(Vec<u8>, Vec<u8>)> {
            let kp = generate_keypair_and_pop(|_| b"pop".to_vec())?;
            let cert = ca.sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: now_secs(),
                ttl_secs: 3600,
            })?;
            Ok((cert.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
        };
        let (ag_cert, ag_key) = sign(10, PeerRole::Agent, "agent-1")?;
        let (con_cert, con_key) = sign(11, PeerRole::Console, "console-1")?;
        let (nfs_cert, nfs_key) = sign(12, PeerRole::GatewayNfs, "gw-nfs-1")?;
        let (s3_cert, s3_key) = sign(13, PeerRole::GatewayS3, "gw-s3-1")?;

        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default()
                .with_state(StateServices::new().with_namespace(PROJECTION_STATE_NS, handler)),
            &ag_cert,
            &ag_key,
            &ca_pem,
        )?;

        let console_client = StateClient::with_tls(
            ClientConfig::mtls(srv.address()),
            PROJECTION_STATE_NS,
            &ca_pem,
            &con_cert,
            &con_key,
        )?;
        let req = sample_req("proj-mtls-1")?;
        console_client.save(PROJECTION_KEY_CREATE, &serde_json::to_vec(&req).unwrap())?;

        // GatewayNfs can read `__gamja_projection`, but mutations fail closed with Unauthorized.
        let nfs_client = StateClient::with_tls(
            ClientConfig::mtls(srv.address()),
            PROJECTION_STATE_NS,
            &ca_pem,
            &nfs_cert,
            &nfs_key,
        )?;
        let nfs_listed: Vec<ProjectionRef> =
            serde_json::from_slice(&nfs_client.load(PROJECTION_KEY_LIST)?.unwrap()).unwrap();
        assert_eq!(nfs_listed.len(), 1);
        assert!(matches!(
            nfs_client.save(
                PROJECTION_KEY_CREATE,
                &serde_json::to_vec(&sample_req("proj-nfs-denied")?).unwrap()
            ),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            nfs_client.remove("delete/proj-mtls-1"),
            Err(Error::Unauthorized)
        ));

        // GatewayS3 is completely denied on `__gamja_projection`.
        let s3_client = StateClient::with_tls(
            ClientConfig::mtls(srv.address()),
            PROJECTION_STATE_NS,
            &ca_pem,
            &s3_cert,
            &s3_key,
        )?;
        assert!(matches!(
            s3_client.load(PROJECTION_KEY_LIST),
            Err(Error::Unauthorized)
        ));

        // Console is denied on dead legacy dummy namespaces `"projections"`, `"autorag"`, `"branches"`.
        for dead_ns in ["projections", "autorag", "branches"] {
            let dead_client = StateClient::with_tls(
                ClientConfig::mtls(srv.address()),
                dead_ns,
                &ca_pem,
                &con_cert,
                &con_key,
            )?;
            assert!(matches!(dead_client.load("any"), Err(Error::Unauthorized)));
        }

        // Console can delete via `__gamja_projection`.
        console_client.remove("delete/proj-mtls-1")?;
        srv.shutdown()?;
        Ok(())
    }
}
