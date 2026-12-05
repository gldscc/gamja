//! Control-plane unified projection catalog service unified onto live `gamja-agent`
//! `pool::projection::ProjectionStore` over [`contracts::projection::PROJECTION_STATE_NS`]
//! (`__gamja_projection`).

use crate::{
    admin_proxy::{build_agent_state_client_with_timeout, parse_agent_addr},
    consensus::ConsensusEngine,
    service_ctx::ControllerServiceCtx,
};
use contracts::{
    StateStore,
    controller::{AgentRecord, PeerRole},
    projection::{
        CreateProjectionReq, DeleteProjectionReq, PROJECTION_KEY_CREATE,
        PROJECTION_KEY_DELETE_ID_PREFIX, PROJECTION_KEY_GET_PREFIX, PROJECTION_KEY_LIST,
        PROJECTION_STATE_NS, ProjectionId, ProjectionRef,
    },
};
use model::{Error, Result, time::now_ms};
use std::{sync::Arc, time::Duration};

const PROJECTION_AGENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Storage-plane unified projection execution port invoked by [`ProjectionService`]
/// against online storage agents.
pub trait ProjectionStorageExecutor: Send + Sync {
    fn create_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &CreateProjectionReq,
    ) -> Result<ProjectionRef>;
    fn get_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        projection_id: &ProjectionId,
    ) -> Result<ProjectionRef>;
    fn list_projections(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<ProjectionRef>>;
    fn delete_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &DeleteProjectionReq,
    ) -> Result<()>;
}

struct MtlsProjectionExecutor<'a> {
    consensus: &'a ConsensusEngine,
}

impl<'a> MtlsProjectionExecutor<'a> {
    fn new(consensus: &'a ConsensusEngine) -> Self {
        Self { consensus }
    }

    fn projection_client(&self, agents: &[Arc<AgentRecord>]) -> Result<transport::StateClient> {
        let agent = agents.first().ok_or_else(|| {
            Error::resource_exhausted("no online storage agents available for projection operation")
        })?;
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        build_agent_state_client_with_timeout(
            self.consensus,
            addr,
            PROJECTION_STATE_NS,
            PROJECTION_AGENT_TIMEOUT,
        )
    }

    fn get_with_client(
        client: &transport::StateClient,
        projection_id: &ProjectionId,
    ) -> Result<ProjectionRef> {
        let Some(raw) = client.load(&format!("{PROJECTION_KEY_GET_PREFIX}{projection_id}"))? else {
            return Err(Error::NotFound);
        };
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_projection get JSON".into()))
    }
}

impl ProjectionStorageExecutor for MtlsProjectionExecutor<'_> {
    fn create_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &CreateProjectionReq,
    ) -> Result<ProjectionRef> {
        let client = self.projection_client(agents)?;
        let encoded = serde_json::to_vec(req).map_err(Error::backend)?;
        client.save(PROJECTION_KEY_CREATE, &encoded)?;
        Self::get_with_client(&client, &req.spec.projection_id)
    }

    fn get_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        projection_id: &ProjectionId,
    ) -> Result<ProjectionRef> {
        let client = self.projection_client(agents)?;
        Self::get_with_client(&client, projection_id)
    }

    fn list_projections(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<ProjectionRef>> {
        let raw = self
            .projection_client(agents)?
            .load(PROJECTION_KEY_LIST)?
            .ok_or_else(|| Error::backend_message("empty response from __gamja_projection list"))?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_projection list JSON".into()))
    }

    fn delete_projection(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &DeleteProjectionReq,
    ) -> Result<()> {
        self.projection_client(agents)?.remove(&format!(
            "{PROJECTION_KEY_DELETE_ID_PREFIX}{}",
            req.projection_id
        ))
    }
}

/// Synchronous control-plane projection service forwarding to `gamja-agent`'s `__gamja_projection`.
pub struct ProjectionService<'a> {
    ctx: ControllerServiceCtx<'a>,
    consensus: &'a ConsensusEngine,
    executor: Option<Arc<dyn ProjectionStorageExecutor>>,
}

impl<'a> ProjectionService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            executor: None,
        }
    }

    /// Construct a [`ProjectionService`] with an explicit [`ProjectionStorageExecutor`] port.
    pub fn with_executor(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
        executor: Arc<dyn ProjectionStorageExecutor>,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            executor: Some(executor),
        }
    }

    fn online_agents(&self, op: &str) -> Result<Vec<Arc<AgentRecord>>> {
        super::online_storage_agents(self.consensus, "projection", op)
    }

    fn exec_with<T>(
        &self,
        f: impl FnOnce(&dyn ProjectionStorageExecutor) -> Result<T>,
    ) -> Result<T> {
        match &self.executor {
            Some(exec) => f(exec.as_ref()),
            None => {
                let mtls = MtlsProjectionExecutor::new(self.consensus);
                f(&mtls)
            }
        }
    }

    /// Persist a new projection catalog entry on `gamja-agent` and record controller audit trail.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("create")?;
        let created = self.exec_with(|e| e.create_projection(&agents, req))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "projection_create",
            req.spec.projection_id.as_str(),
            format!(
                "source={} export={}",
                req.spec.source.kind_str(),
                req.spec.export_path
            ),
        )?;
        Ok(created)
    }

    /// Fetch a single projection catalog entry by ID from `gamja-agent`.
    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("get")?;
        self.exec_with(|e| e.get_projection(&agents, projection_id))
    }

    /// List all persisted projection catalog entries from `gamja-agent`.
    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("list")?;
        self.exec_with(|e| e.list_projections(&agents))
    }

    /// Delete a projection catalog entry on `gamja-agent` and record controller audit trail.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("delete")?;
        self.exec_with(|e| e.delete_projection(&agents, req))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "projection_delete",
            req.projection_id.as_str(),
            "deleted projection on storage agent".to_owned(),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ControllerNode,
        config::{ControllerConfig, init_cluster},
        store::ControllerCommand,
    };
    use contracts::{
        agent::NodeState,
        replication::{ReplicaGroupId, ReplicaId, ReplicaRole},
    };
    use parking_lot::Mutex;
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, TcpListener},
    };

    fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn start_test_controller(root: &std::path::Path) -> ControllerNode {
        let port = free_port();
        let cfg: ControllerConfig = serde_json::from_str(&format!(
            r#"{{"cluster_id":"proj-unit","group_id":"{}","replica_id":"{}","node_id":"ctrl-1","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:{}","state_dir":{},"peers":[],"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"]}}"#,
            ReplicaGroupId([4; 16]).to_hex(),
            ReplicaId([4; 16]).to_hex(),
            free_port(),
            serde_json::to_string(&root.join("ctrl-1")).unwrap(),
        ))
        .unwrap();
        init_cluster(std::slice::from_ref(&cfg)).unwrap();
        ControllerNode::start(cfg).unwrap()
    }

    fn register_agent(node: &ControllerNode, id: u8, node_id: &str, state: NodeState) {
        let mut rep = [0u8; 16];
        rep[15] = id;
        let rec = AgentRecord {
            replica_id: ReplicaId(rep),
            pool_id: ReplicaId(rep).to_hex(),
            node_id: node_id.into(),
            rack: "rack-a".into(),
            rpc_addr: format!("127.0.0.1:{}", 17300 + u16::from(id)),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: state,
            last_heartbeat_ms: now_ms(),
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        };
        node.consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(rec),
            })
            .unwrap()
            .into_result()
            .unwrap();
    }

    #[derive(Default)]
    struct MockProjectionExecutor {
        items: Mutex<BTreeMap<String, ProjectionRef>>,
        fail_msg: Mutex<Option<String>>,
        calls: Mutex<Vec<String>>,
    }

    impl MockProjectionExecutor {
        fn maybe_fail(&self) -> Result<()> {
            if let Some(msg) = self.fail_msg.lock().clone() {
                return Err(Error::resource_exhausted(msg));
            }
            Ok(())
        }
    }

    impl ProjectionStorageExecutor for MockProjectionExecutor {
        fn create_projection(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &CreateProjectionReq,
        ) -> Result<ProjectionRef> {
            self.calls.lock().push(format!(
                "create:{}:{}",
                req.spec.projection_id,
                agents.len()
            ));
            self.maybe_fail()?;
            let mut guard = self.items.lock();
            if guard.contains_key(req.spec.projection_id.as_str()) {
                return Err(Error::Conflict("projection exists".into()));
            }
            let pref = ProjectionRef {
                projection_id: req.spec.projection_id.clone(),
                export_path: req.spec.export_path.clone(),
                source: req.spec.source.clone(),
                mode: req.spec.mode.clone(),
                rbac: req.spec.rbac.clone(),
                file_count: req.spec.entries.len() as u64,
                dir_count: 1,
                total_bytes: 0,
                copied_bytes: 0,
                created_at_ms: 1_700_000_000_000,
            };
            guard.insert(pref.projection_id.as_str().to_owned(), pref.clone());
            Ok(pref)
        }

        fn get_projection(
            &self,
            agents: &[Arc<AgentRecord>],
            projection_id: &ProjectionId,
        ) -> Result<ProjectionRef> {
            self.calls
                .lock()
                .push(format!("get:{projection_id}:{}", agents.len()));
            self.maybe_fail()?;
            self.items
                .lock()
                .get(projection_id.as_str())
                .cloned()
                .ok_or(Error::NotFound)
        }

        fn list_projections(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<ProjectionRef>> {
            self.calls.lock().push(format!("list:{}", agents.len()));
            self.maybe_fail()?;
            Ok(self.items.lock().values().cloned().collect())
        }

        fn delete_projection(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &DeleteProjectionReq,
        ) -> Result<()> {
            self.calls
                .lock()
                .push(format!("delete:{}:{}", req.projection_id, agents.len()));
            self.maybe_fail()?;
            self.items
                .lock()
                .remove(req.projection_id.as_str())
                .map(|_| ())
                .ok_or(Error::NotFound)
        }
    }

    #[test]
    fn projection_service_fails_closed_without_agents_or_on_agent_error_and_forwards_real_ops()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let node = start_test_controller(dir.path());
        let exec = Arc::new(MockProjectionExecutor::default());
        let svc = ProjectionService::with_executor(
            node.consensus(),
            "cli-admin",
            PeerRole::CliAdmin,
            exec.clone(),
        );
        let req: CreateProjectionReq = serde_json::from_str(
            r#"{"spec":{"projection_id":"proj-1","export_path":"/s3/lake","source":{"kind":"s3_bucket","bucket":"lake","prefix":"ml/"},"mode":{"kind":"read_only"},"rbac":{"owner_principal":"alice","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true},"entries":[]}}"#,
        )
        .unwrap();
        let id = ProjectionId::parse("proj-1")?;
        let del = DeleteProjectionReq {
            projection_id: id.clone(),
        };

        // 1. Zero online agents -> every op fails closed.
        assert!(matches!(
            svc.create_projection(&req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.get_projection(&id),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.list_projections(),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.delete_projection(&del),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(exec.calls.lock().is_empty());

        // 2. Active agent + failing executor -> fails closed without audit entry.
        register_agent(&node, 1, "agent-active", NodeState::Active);
        let audit_before = node.store().list_audit(0, 128)?.0.len();
        *exec.fail_msg.lock() = Some("agent storage offline".into());
        assert!(matches!(
            svc.create_projection(&req),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before);

        // 3. Succeeding executor persists and reads back from agent, auditing writes.
        *exec.fail_msg.lock() = None;
        let created = svc.create_projection(&req)?;
        assert_eq!(created.copied_bytes, 0);
        assert!(matches!(
            svc.create_projection(&req),
            Err(Error::Conflict(_))
        ));
        assert_eq!(svc.get_projection(&id)?, created);
        assert_eq!(svc.list_projections()?.len(), 1);
        svc.delete_projection(&del)?;
        assert!(svc.list_projections()?.is_empty());
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before + 2);

        drop(svc);
        node.shutdown()
    }
}
