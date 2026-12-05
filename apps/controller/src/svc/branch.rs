//! Control-plane [`contracts::branch::BranchPort`] service unified onto live `gamja-agent`
//! `pool::BranchStore` over [`contracts::branch::BRANCH_STATE_NS`] (`__gamja_branch`).

use crate::{
    admin_proxy::{build_agent_state_client_with_timeout, parse_agent_addr},
    consensus::ConsensusEngine,
    service_ctx::ControllerServiceCtx,
};
use contracts::{
    StateStore,
    branch::{
        AsOfPoint, BRANCH_KEY_CREATE_PREFIX, BRANCH_KEY_DELETE_ID_PREFIX, BRANCH_KEY_DIFF_PREFIX,
        BRANCH_KEY_GET_PREFIX, BRANCH_KEY_LIST, BRANCH_KEY_LIST_PREFIX, BRANCH_KEY_MERGE_PREFIX,
        BRANCH_KEY_RESOLVE_AS_OF_PREFIX, BRANCH_STATE_NS, BranchDiffEntry, BranchId, BranchPort,
        BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
        MergeReport,
    },
    controller::{AgentRecord, PeerRole},
};
use model::{Error, Result, time::now_ms};
use serde::de::DeserializeOwned;
use std::{sync::Arc, time::Duration};

const BRANCH_AGENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Storage-plane COW branch execution port invoked by [`BranchService`] against online agents.
pub trait BranchStorageExecutor: Send + Sync {
    fn create_branch(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &CreateBranchReq,
    ) -> Result<BranchRef>;
    fn get_branch(&self, agents: &[Arc<AgentRecord>], branch_id: &BranchId) -> Result<BranchRef>;
    fn list_branches(
        &self,
        agents: &[Arc<AgentRecord>],
        scope: Option<&BranchScope>,
    ) -> Result<Vec<BranchRef>>;
    fn delete_branch(&self, agents: &[Arc<AgentRecord>], req: &DeleteBranchReq) -> Result<()>;
    fn diff_branches(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &DiffBranchReq,
    ) -> Result<Vec<BranchDiffEntry>>;
    fn merge_branch(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &MergeBranchReq,
    ) -> Result<MergeReport>;
    fn resolve_as_of(&self, agents: &[Arc<AgentRecord>], as_of: AsOfPoint) -> Result<u64>;
}

struct MtlsBranchExecutor<'a> {
    consensus: &'a ConsensusEngine,
}

impl<'a> MtlsBranchExecutor<'a> {
    fn new(consensus: &'a ConsensusEngine) -> Self {
        Self { consensus }
    }

    fn branch_client(&self, agents: &[Arc<AgentRecord>]) -> Result<transport::StateClient> {
        let agent = agents.first().ok_or_else(|| {
            Error::resource_exhausted("no online storage agents available for branch operation")
        })?;
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        build_agent_state_client_with_timeout(
            self.consensus,
            addr,
            BRANCH_STATE_NS,
            BRANCH_AGENT_TIMEOUT,
        )
    }

    fn load_json<T: DeserializeOwned>(
        &self,
        agents: &[Arc<AgentRecord>],
        key: &str,
        label: &str,
    ) -> Result<T> {
        let raw = self.branch_client(agents)?.load(key)?.ok_or_else(|| {
            Error::backend_message(format!("empty response from __gamja_branch {label}"))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption(format!("invalid __gamja_branch {label} JSON").into()))
    }
}

impl BranchStorageExecutor for MtlsBranchExecutor<'_> {
    fn create_branch(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &CreateBranchReq,
    ) -> Result<BranchRef> {
        let payload = serde_json::to_string(req).map_err(Error::backend)?;
        self.load_json(
            agents,
            &format!("{BRANCH_KEY_CREATE_PREFIX}{payload}"),
            "create",
        )
    }

    fn get_branch(&self, agents: &[Arc<AgentRecord>], branch_id: &BranchId) -> Result<BranchRef> {
        let Some(raw) = self
            .branch_client(agents)?
            .load(&format!("{BRANCH_KEY_GET_PREFIX}{branch_id}"))?
        else {
            return Err(Error::NotFound);
        };
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_branch get JSON".into()))
    }

    fn list_branches(
        &self,
        agents: &[Arc<AgentRecord>],
        scope: Option<&BranchScope>,
    ) -> Result<Vec<BranchRef>> {
        let key = match scope {
            Some(s) => {
                let payload = serde_json::to_string(s).map_err(Error::backend)?;
                format!("{BRANCH_KEY_LIST_PREFIX}{payload}")
            }
            None => BRANCH_KEY_LIST.to_owned(),
        };
        self.load_json(agents, &key, "list")
    }

    fn delete_branch(&self, agents: &[Arc<AgentRecord>], req: &DeleteBranchReq) -> Result<()> {
        self.branch_client(agents)?
            .remove(&format!("{BRANCH_KEY_DELETE_ID_PREFIX}{}", req.branch_id))
    }

    fn diff_branches(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &DiffBranchReq,
    ) -> Result<Vec<BranchDiffEntry>> {
        let payload = serde_json::to_string(req).map_err(Error::backend)?;
        self.load_json(
            agents,
            &format!("{BRANCH_KEY_DIFF_PREFIX}{payload}"),
            "diff",
        )
    }

    fn merge_branch(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &MergeBranchReq,
    ) -> Result<MergeReport> {
        let payload = serde_json::to_string(req).map_err(Error::backend)?;
        self.load_json(
            agents,
            &format!("{BRANCH_KEY_MERGE_PREFIX}{payload}"),
            "merge",
        )
    }

    fn resolve_as_of(&self, agents: &[Arc<AgentRecord>], as_of: AsOfPoint) -> Result<u64> {
        let payload = serde_json::to_string(&as_of).map_err(Error::backend)?;
        self.load_json(
            agents,
            &format!("{BRANCH_KEY_RESOLVE_AS_OF_PREFIX}{payload}"),
            "resolve_as_of",
        )
    }
}

/// Synchronous control-plane branch service forwarding to `gamja-agent`'s `__gamja_branch`.
pub struct BranchService<'a> {
    ctx: ControllerServiceCtx<'a>,
    consensus: &'a ConsensusEngine,
    executor: Option<Arc<dyn BranchStorageExecutor>>,
}

impl<'a> BranchService<'a> {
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

    /// Construct a [`BranchService`] with an explicit [`BranchStorageExecutor`] port.
    pub fn with_executor(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
        executor: Arc<dyn BranchStorageExecutor>,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            executor: Some(executor),
        }
    }

    fn online_agents(&self, op: &str) -> Result<Vec<Arc<AgentRecord>>> {
        super::online_storage_agents(self.consensus, "branch", op)
    }

    fn exec_with<T>(&self, f: impl FnOnce(&dyn BranchStorageExecutor) -> Result<T>) -> Result<T> {
        match &self.executor {
            Some(exec) => f(exec.as_ref()),
            None => {
                let mtls = MtlsBranchExecutor::new(self.consensus);
                f(&mtls)
            }
        }
    }
}

impl BranchPort for BranchService<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("create")?;
        let created = self.exec_with(|e| e.create_branch(&agents, req))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "branch_create",
            req.branch_id.as_str(),
            format!(
                "scope={}:{} base_gen={}",
                req.scope.kind_str(),
                req.scope.target(),
                created.base_generation
            ),
        )?;
        Ok(created)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("get")?;
        self.exec_with(|e| e.get_branch(&agents, branch_id))
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("list")?;
        self.exec_with(|e| e.list_branches(&agents, scope))
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("delete")?;
        self.exec_with(|e| e.delete_branch(&agents, req))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "branch_delete",
            req.branch_id.as_str(),
            "deleted branch on storage agent".to_owned(),
        )?;
        Ok(())
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("diff")?;
        self.exec_with(|e| e.diff_branches(&agents, req))
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("merge")?;
        let report = self.exec_with(|e| e.merge_branch(&agents, req))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "branch_merge",
            req.source_branch.as_str(),
            format!(
                "target={} strategy={:?} merged_keys={} deleted_keys={}",
                req.target_branch, req.strategy, report.merged_keys, report.deleted_keys
            ),
        )?;
        Ok(report)
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("resolve_as_of")?;
        self.exec_with(|e| e.resolve_as_of(&agents, as_of))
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
        branch::{BranchDiffKind, BranchStatus, MergeStrategy},
        replication::{ReplicaGroupId, ReplicaId, ReplicaRole},
    };
    use parking_lot::Mutex;
    use std::net::{Ipv4Addr, TcpListener};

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
            r#"{{"cluster_id":"branch-unit","group_id":"{}","replica_id":"{}","node_id":"ctrl-1","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:{}","state_dir":{},"peers":[],"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"]}}"#,
            ReplicaGroupId([2; 16]).to_hex(),
            ReplicaId([2; 16]).to_hex(),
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
            rpc_addr: format!("127.0.0.1:{}", 17100 + u16::from(id)),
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
    struct MockBranchExecutor {
        calls: Mutex<Vec<String>>,
        fail_msg: Mutex<Option<String>>,
        diff_entries: Mutex<Vec<BranchDiffEntry>>,
    }

    impl MockBranchExecutor {
        fn maybe_fail(&self) -> Result<()> {
            if let Some(msg) = self.fail_msg.lock().clone() {
                return Err(Error::resource_exhausted(msg));
            }
            Ok(())
        }
    }

    impl BranchStorageExecutor for MockBranchExecutor {
        fn create_branch(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &CreateBranchReq,
        ) -> Result<BranchRef> {
            self.calls
                .lock()
                .push(format!("create:{}:{}", req.branch_id, agents.len()));
            self.maybe_fail()?;
            Ok(BranchRef {
                branch_id: req.branch_id.clone(),
                parent_branch: req.parent_branch.clone(),
                scope: req.scope.clone(),
                base_generation: 7,
                base_timestamp_ms: 1_700_000_000_000,
                created_at_ms: 1_700_000_000_000,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            })
        }

        fn get_branch(
            &self,
            agents: &[Arc<AgentRecord>],
            branch_id: &BranchId,
        ) -> Result<BranchRef> {
            self.calls
                .lock()
                .push(format!("get:{branch_id}:{}", agents.len()));
            self.maybe_fail()?;
            Ok(BranchRef {
                branch_id: branch_id.clone(),
                parent_branch: None,
                scope: BranchScope::Table("orders".into()),
                base_generation: 7,
                base_timestamp_ms: 1_700_000_000_000,
                created_at_ms: 1_700_000_000_000,
                overlay_key_count: 2,
                status: BranchStatus::Active,
            })
        }

        fn list_branches(
            &self,
            agents: &[Arc<AgentRecord>],
            scope: Option<&BranchScope>,
        ) -> Result<Vec<BranchRef>> {
            self.calls.lock().push(format!(
                "list:{}:{}",
                scope.map(BranchScope::target).unwrap_or("*"),
                agents.len()
            ));
            self.maybe_fail()?;
            Ok(vec![self.get_branch(agents, &BranchId::parse("exp/a")?)?])
        }

        fn delete_branch(&self, agents: &[Arc<AgentRecord>], req: &DeleteBranchReq) -> Result<()> {
            self.calls
                .lock()
                .push(format!("delete:{}:{}", req.branch_id, agents.len()));
            self.maybe_fail()
        }

        fn diff_branches(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &DiffBranchReq,
        ) -> Result<Vec<BranchDiffEntry>> {
            self.calls.lock().push(format!(
                "diff:{}->{}:{}",
                req.source_branch,
                req.target_branch,
                agents.len()
            ));
            self.maybe_fail()?;
            Ok(self.diff_entries.lock().clone())
        }

        fn merge_branch(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &MergeBranchReq,
        ) -> Result<MergeReport> {
            self.calls.lock().push(format!(
                "merge:{}->{}:{}",
                req.source_branch,
                req.target_branch,
                agents.len()
            ));
            self.maybe_fail()?;
            Ok(MergeReport {
                source_branch: req.source_branch.clone(),
                target_branch: req.target_branch.clone(),
                strategy: req.strategy,
                merged_keys: 2,
                deleted_keys: 1,
                overwritten_keys: 1,
                conflicts: Vec::new(),
                committed_generation: Some(9),
                merged_at_ms: 1_700_000_001_000,
            })
        }

        fn resolve_as_of(&self, agents: &[Arc<AgentRecord>], as_of: AsOfPoint) -> Result<u64> {
            self.calls
                .lock()
                .push(format!("as_of:{as_of:?}:{}", agents.len()));
            self.maybe_fail()?;
            Ok(7)
        }
    }

    #[test]
    fn branch_service_fails_closed_without_agents_or_on_agent_error_and_forwards_real_ops()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let node = start_test_controller(dir.path());
        let exec = Arc::new(MockBranchExecutor::default());
        let diff_entry = BranchDiffEntry {
            key_hex: "6b6579".into(),
            kind: BranchDiffKind::Added,
            source_size: Some(11),
            target_size: None,
        };
        exec.diff_entries.lock().push(diff_entry.clone());
        let svc = BranchService::with_executor(
            node.consensus(),
            "cli-admin",
            PeerRole::CliAdmin,
            exec.clone(),
        );

        let create_req = CreateBranchReq {
            branch_id: BranchId::parse("exp/a")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: None,
        };
        let diff_req = DiffBranchReq {
            source_branch: BranchId::parse("exp/a")?,
            target_branch: BranchId::main(),
            prefix_hex: None,
            limit: Some(64),
        };
        let merge_req = MergeBranchReq {
            source_branch: BranchId::parse("exp/a")?,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
        };
        let del_req = DeleteBranchReq {
            branch_id: BranchId::parse("exp/a")?,
        };

        // 1. Zero online agents -> every op fails closed without calling executor.
        assert!(matches!(
            svc.create_branch(&create_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.get_branch(&BranchId::parse("exp/a")?),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.list_branches(None),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.diff_branches(&diff_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.merge_branch(&merge_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.delete_branch(&del_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.resolve_as_of(AsOfPoint::Latest),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(exec.calls.lock().is_empty());

        // 2. Only fenced agent -> still fails closed.
        register_agent(&node, 1, "agent-fenced", NodeState::Fenced);
        assert!(matches!(
            svc.diff_branches(&diff_req),
            Err(Error::ResourceExhausted(_))
        ));

        // 3. Active agent + failing executor -> fails closed and commits no audit entry.
        register_agent(&node, 2, "agent-active", NodeState::Active);
        let audit_before = node.store().list_audit(0, 128)?.0.len();
        *exec.fail_msg.lock() = Some("agent io failure".into());
        assert!(matches!(
            svc.create_branch(&create_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.diff_branches(&diff_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.merge_branch(&merge_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.delete_branch(&del_req),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before);

        // 4. Succeeding executor returns real diff/merge/as_of results and records audit entries.
        *exec.fail_msg.lock() = None;
        let created = svc.create_branch(&create_req)?;
        assert_eq!(created.base_generation, 7);
        assert_eq!(svc.diff_branches(&diff_req)?, vec![diff_entry]);
        let report = svc.merge_branch(&merge_req)?;
        assert_eq!(
            (
                report.merged_keys,
                report.deleted_keys,
                report.overwritten_keys,
                report.committed_generation
            ),
            (2, 1, 1, Some(9))
        );
        assert_eq!(svc.resolve_as_of(AsOfPoint::Latest)?, 7);
        assert_eq!(svc.list_branches(None)?.len(), 1);
        svc.delete_branch(&del_req)?;
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before + 3);

        drop(svc);
        node.shutdown()
    }
}
