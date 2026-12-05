//! Control-plane Auto-RAG policy catalog, stats, and DLQ service unified onto live
//! `gamja-agent` `AutoRagRuntime` over [`contracts::auto_rag::AUTO_RAG_STATE_NS`]
//! (`__gamja_auto_rag`).
//!
//! All API-facing reads ALWAYS return `.masked()` copies so `dense_embed.api_key` is never
//! exposed in plaintext over GET/list/status/upsert responses.

use crate::{
    admin_proxy::{build_agent_state_client_with_timeout, parse_agent_addr},
    consensus::ConsensusEngine,
    service_ctx::ControllerServiceCtx,
};
use contracts::{
    StateStore,
    auto_rag::{
        AUTO_RAG_KEY_LIST_DLQ, AUTO_RAG_KEY_LIST_DLQ_PREFIX, AUTO_RAG_KEY_LIST_POLICIES,
        AUTO_RAG_KEY_POLICY_PREFIX, AUTO_RAG_KEY_REPLAY_DLQ, AUTO_RAG_KEY_REPLAY_DLQ_PREFIX,
        AUTO_RAG_KEY_STATUS_PREFIX, AUTO_RAG_STATE_NS, AutoRagDlqEntry, AutoRagPolicy,
        AutoRagStatusReply, CreateAutoRagPolicyReq, validate_policy_id,
    },
    controller::{AgentRecord, PeerRole},
};
use model::{Error, Result, time::now_ms};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

const AUTORAG_AGENT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REPLAY_LIMIT: usize = 256;

/// Summary returned after replaying pending Auto-RAG DLQ entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagDlqReplayReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
    pub replayed_ids: Vec<String>,
}

/// Storage-plane Auto-RAG execution port invoked by [`AutoRagService`] against online agents.
pub trait AutoRagStorageExecutor: Send + Sync {
    fn list_policies(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<AutoRagPolicy>>;
    fn get_status(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: &str,
    ) -> Result<AutoRagStatusReply>;
    fn list_dlq(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagDlqEntry>>;
    fn upsert_policy(
        &self,
        agents: &[Arc<AgentRecord>],
        policy: &AutoRagPolicy,
    ) -> Result<AutoRagStatusReply>;
    fn delete_policy(&self, agents: &[Arc<AgentRecord>], policy_id: &str) -> Result<()>;
    fn replay_dlq(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport>;
}

struct MtlsAutoRagExecutor<'a> {
    consensus: &'a ConsensusEngine,
}

impl<'a> MtlsAutoRagExecutor<'a> {
    fn new(consensus: &'a ConsensusEngine) -> Self {
        Self { consensus }
    }

    fn autorag_client(&self, agents: &[Arc<AgentRecord>]) -> Result<transport::StateClient> {
        let agent = agents.first().ok_or_else(|| {
            Error::resource_exhausted("no online storage agents available for autorag operation")
        })?;
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        build_agent_state_client_with_timeout(
            self.consensus,
            addr,
            AUTO_RAG_STATE_NS,
            AUTORAG_AGENT_TIMEOUT,
        )
    }

    fn load_json_vec<T: DeserializeOwned>(
        client: &transport::StateClient,
        key: &str,
        label: &str,
    ) -> Result<Vec<T>> {
        let raw = client.load(key)?.ok_or_else(|| {
            Error::backend_message(format!("empty response from __gamja_auto_rag {label}"))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption(format!("invalid __gamja_auto_rag {label} JSON").into()))
    }

    fn get_status_with_client(
        client: &transport::StateClient,
        policy_id: &str,
    ) -> Result<AutoRagStatusReply> {
        let key = format!("{AUTO_RAG_KEY_STATUS_PREFIX}{policy_id}");
        let Some(raw) = client.load(&key)? else {
            return Err(Error::NotFound);
        };
        let mut status: AutoRagStatusReply = serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_auto_rag status JSON".into()))?;
        status.policy = status.policy.masked();
        Ok(status)
    }

    fn list_dlq_with_client(
        client: &transport::StateClient,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagDlqEntry>> {
        let key = match policy_id {
            Some(pid) => format!("{AUTO_RAG_KEY_LIST_DLQ_PREFIX}{pid}"),
            None => AUTO_RAG_KEY_LIST_DLQ.to_owned(),
        };
        Self::load_json_vec(client, &key, "list_dlq")
    }

    fn replay_policy_dlq(
        client: &transport::StateClient,
        policy_id: &str,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport> {
        let before = Self::get_status_with_client(client, policy_id)?;
        if let Some(eid) = entry_id
            && !before.dlq_entries.iter().any(|e| e.entry_id == eid)
        {
            return Err(Error::NotFound);
        }
        let target_ids: Vec<String> = before
            .dlq_entries
            .iter()
            .filter(|e| entry_id.is_none_or(|eid| e.entry_id == eid))
            .take(limit)
            .map(|e| e.entry_id.clone())
            .collect();

        let payload = serde_json::to_vec(&serde_json::json!({
            "entry_id": entry_id,
            "limit": limit,
        }))
        .map_err(Error::backend)?;
        client.save(
            &format!("{AUTO_RAG_KEY_REPLAY_DLQ_PREFIX}{policy_id}"),
            &payload,
        )?;

        let after = Self::get_status_with_client(client, policy_id)?;
        Ok(build_replay_report(&target_ids, &after.dlq_entries))
    }
}

fn build_replay_report(
    target_ids: &[String],
    after_entries: &[AutoRagDlqEntry],
) -> AutoRagDlqReplayReport {
    let remaining: BTreeSet<&str> = after_entries.iter().map(|e| e.entry_id.as_str()).collect();
    let replayed_ids: Vec<String> = target_ids
        .iter()
        .filter(|id| !remaining.contains(id.as_str()))
        .cloned()
        .collect();
    let attempted = target_ids.len();
    let recovered = replayed_ids.len();
    let still_failing = attempted.saturating_sub(recovered);
    AutoRagDlqReplayReport {
        attempted,
        recovered,
        still_failing,
        replayed_ids,
    }
}

impl AutoRagStorageExecutor for MtlsAutoRagExecutor<'_> {
    fn list_policies(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<AutoRagPolicy>> {
        let client = self.autorag_client(agents)?;
        let policies: Vec<AutoRagPolicy> =
            Self::load_json_vec(&client, AUTO_RAG_KEY_LIST_POLICIES, "list_policies")?;
        Ok(policies.into_iter().map(|p| p.masked()).collect())
    }

    fn get_status(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: &str,
    ) -> Result<AutoRagStatusReply> {
        let client = self.autorag_client(agents)?;
        Self::get_status_with_client(&client, policy_id)
    }

    fn list_dlq(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagDlqEntry>> {
        let client = self.autorag_client(agents)?;
        Self::list_dlq_with_client(&client, policy_id)
    }

    fn upsert_policy(
        &self,
        agents: &[Arc<AgentRecord>],
        policy: &AutoRagPolicy,
    ) -> Result<AutoRagStatusReply> {
        let client = self.autorag_client(agents)?;
        let encoded = serde_json::to_vec(policy).map_err(Error::backend)?;
        client.save(
            &format!("{AUTO_RAG_KEY_POLICY_PREFIX}{}", policy.policy_id),
            &encoded,
        )?;
        Self::get_status_with_client(&client, &policy.policy_id)
    }

    fn delete_policy(&self, agents: &[Arc<AgentRecord>], policy_id: &str) -> Result<()> {
        self.autorag_client(agents)?
            .remove(&format!("{AUTO_RAG_KEY_POLICY_PREFIX}{policy_id}"))
    }

    fn replay_dlq(
        &self,
        agents: &[Arc<AgentRecord>],
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport> {
        let client = self.autorag_client(agents)?;
        if let Some(pid) = policy_id {
            return Self::replay_policy_dlq(&client, pid, entry_id, limit);
        }
        if let Some(eid) = entry_id {
            let all_before = Self::list_dlq_with_client(&client, None)?;
            let Some(entry) = all_before.into_iter().find(|e| e.entry_id == eid) else {
                return Err(Error::NotFound);
            };
            return Self::replay_policy_dlq(&client, &entry.policy_id, Some(eid), limit);
        }
        let before = Self::list_dlq_with_client(&client, None)?;
        let target_ids: Vec<String> = before.into_iter().take(limit).map(|e| e.entry_id).collect();
        let payload = serde_json::to_vec(&serde_json::json!({
            "policy_id": Option::<String>::None,
            "limit": limit,
        }))
        .map_err(Error::backend)?;
        client.save(AUTO_RAG_KEY_REPLAY_DLQ, &payload)?;
        let after = Self::list_dlq_with_client(&client, None)?;
        Ok(build_replay_report(&target_ids, &after))
    }
}

/// Synchronous control-plane Auto-RAG service forwarding to `gamja-agent`'s `__gamja_auto_rag`.
pub struct AutoRagService<'a> {
    ctx: ControllerServiceCtx<'a>,
    consensus: &'a ConsensusEngine,
    executor: Option<Arc<dyn AutoRagStorageExecutor>>,
}

impl<'a> AutoRagService<'a> {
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

    /// Construct an [`AutoRagService`] with an explicit [`AutoRagStorageExecutor`] port.
    pub fn with_executor(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
        executor: Arc<dyn AutoRagStorageExecutor>,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            executor: Some(executor),
        }
    }

    fn online_agents(&self, op: &str) -> Result<Vec<Arc<AgentRecord>>> {
        super::online_storage_agents(self.consensus, "autorag", op)
    }

    fn exec_with<T>(&self, f: impl FnOnce(&dyn AutoRagStorageExecutor) -> Result<T>) -> Result<T> {
        match &self.executor {
            Some(exec) => f(exec.as_ref()),
            None => {
                let mtls = MtlsAutoRagExecutor::new(self.consensus);
                f(&mtls)
            }
        }
    }

    /// Persist or update an Auto-RAG indexing policy on `gamja-agent` (returning masked reply).
    pub fn upsert_policy(&self, req: &CreateAutoRagPolicyReq) -> Result<AutoRagStatusReply> {
        let now_ms = now_ms();
        let policy = req.clone().into_policy(now_ms)?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("upsert")?;
        let mut status = self.exec_with(|e| e.upsert_policy(&agents, &policy))?;
        status.policy = status.policy.masked();
        self.ctx.record_audit_after_effect(
            now_ms,
            "autorag_upsert",
            &req.policy_id,
            format!("bucket={} table={}", req.source_bucket, req.target_table),
        )?;
        Ok(status)
    }

    /// List all persisted Auto-RAG policies (always masked) from `gamja-agent`.
    pub fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("list_policies")?;
        let policies = self.exec_with(|e| e.list_policies(&agents))?;
        Ok(policies.into_iter().map(|p| p.masked()).collect())
    }

    /// Fetch a masked Auto-RAG policy, cumulative stats, and pending DLQ entries by ID.
    pub fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        validate_policy_id(policy_id)?;
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("status")?;
        let mut status = self.exec_with(|e| e.get_status(&agents, policy_id))?;
        status.policy = status.policy.masked();
        Ok(status)
    }

    /// List all persisted Auto-RAG policies (always masked) with stats and DLQ entries.
    pub fn list_statuses(
        &self,
        source_bucket: Option<&str>,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagStatusReply>> {
        let bucket = source_bucket.filter(|s| !s.is_empty());
        let pid = policy_id.filter(|s| !s.is_empty());
        if let Some(id) = pid {
            validate_policy_id(id)?;
        }
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("list_statuses")?;

        if let Some(id) = pid {
            return match self.exec_with(|e| e.get_status(&agents, id)) {
                Ok(mut status) => {
                    status.policy = status.policy.masked();
                    if bucket.is_none_or(|b| status.policy.source_bucket == b) {
                        Ok(vec![status])
                    } else {
                        Ok(Vec::new())
                    }
                }
                Err(Error::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            };
        }

        let policies = self.exec_with(|e| e.list_policies(&agents))?;
        let mut items = Vec::with_capacity(policies.len());
        for policy in policies {
            if bucket.is_some_and(|b| policy.source_bucket != b) {
                continue;
            }
            match self.exec_with(|e| e.get_status(&agents, &policy.policy_id)) {
                Ok(mut status) => {
                    status.policy = status.policy.masked();
                    items.push(status);
                }
                Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(items)
    }

    /// Delete an Auto-RAG policy, its stats, and its DLQ entries on `gamja-agent`.
    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        self.ctx.require_leader()?;
        let agents = self.online_agents("delete")?;
        self.exec_with(|e| e.delete_policy(&agents, policy_id))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "autorag_delete",
            policy_id,
            "deleted Auto-RAG policy on storage agent".to_owned(),
        )?;
        Ok(())
    }

    /// List pending Auto-RAG DLQ entries, optionally filtered by `policy_id`.
    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        let pid = policy_id.filter(|s| !s.is_empty());
        if let Some(id) = pid {
            validate_policy_id(id)?;
        }
        self.ctx.require_readable_quorum()?;
        let agents = self.online_agents("list_dlq")?;
        self.exec_with(|e| e.list_dlq(&agents, pid))
    }

    /// Replay pending Auto-RAG DLQ entries on `gamja-agent`.
    pub fn replay_dlq(
        &self,
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument("replay limit must be >= 1".into()));
        }
        let pid = policy_id.filter(|s| !s.is_empty());
        let eid = entry_id.filter(|s| !s.is_empty());
        if let Some(id) = pid {
            validate_policy_id(id)?;
        }
        if let Some(id) = eid {
            validate_policy_id(id)?;
        }
        self.ctx.require_leader()?;
        let agents = self.online_agents("replay_dlq")?;
        let capped = limit.clamp(1, MAX_REPLAY_LIMIT);
        let report = self.exec_with(|e| e.replay_dlq(&agents, pid, eid, capped))?;
        self.ctx.record_audit_after_effect(
            now_ms(),
            "autorag_dlq_replay",
            pid.unwrap_or("all"),
            format!(
                "attempted={} recovered={} still_failing={} entry_id={eid:?}",
                report.attempted, report.recovered, report.still_failing
            ),
        )?;
        Ok(report)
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
        auto_rag::AutoRagStats,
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
            r#"{{"cluster_id":"autorag-unit","group_id":"{}","replica_id":"{}","node_id":"ctrl-1","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:{}","state_dir":{},"peers":[],"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"]}}"#,
            ReplicaGroupId([3; 16]).to_hex(),
            ReplicaId([3; 16]).to_hex(),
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
            rpc_addr: format!("127.0.0.1:{}", 17200 + u16::from(id)),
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
    struct MockAutoRagExecutor {
        records: Mutex<BTreeMap<String, AutoRagStatusReply>>,
        fail_msg: Mutex<Option<String>>,
        calls: Mutex<Vec<String>>,
    }

    impl MockAutoRagExecutor {
        fn maybe_fail(&self) -> Result<()> {
            if let Some(msg) = self.fail_msg.lock().clone() {
                return Err(Error::resource_exhausted(msg));
            }
            Ok(())
        }
    }

    impl AutoRagStorageExecutor for MockAutoRagExecutor {
        fn list_policies(&self, agents: &[Arc<AgentRecord>]) -> Result<Vec<AutoRagPolicy>> {
            self.calls
                .lock()
                .push(format!("list_policies:{}", agents.len()));
            self.maybe_fail()?;
            Ok(self
                .records
                .lock()
                .values()
                .map(|r| r.policy.clone())
                .collect())
        }

        fn get_status(
            &self,
            agents: &[Arc<AgentRecord>],
            policy_id: &str,
        ) -> Result<AutoRagStatusReply> {
            self.calls
                .lock()
                .push(format!("status:{policy_id}:{}", agents.len()));
            self.maybe_fail()?;
            self.records
                .lock()
                .get(policy_id)
                .cloned()
                .ok_or(Error::NotFound)
        }

        fn list_dlq(
            &self,
            agents: &[Arc<AgentRecord>],
            policy_id: Option<&str>,
        ) -> Result<Vec<AutoRagDlqEntry>> {
            self.calls.lock().push(format!(
                "list_dlq:{}:{}",
                policy_id.unwrap_or("*"),
                agents.len()
            ));
            self.maybe_fail()?;
            let guard = self.records.lock();
            Ok(guard
                .values()
                .filter(|r| policy_id.is_none_or(|pid| r.policy.policy_id == pid))
                .flat_map(|r| r.dlq_entries.clone())
                .collect())
        }

        fn upsert_policy(
            &self,
            agents: &[Arc<AgentRecord>],
            policy: &AutoRagPolicy,
        ) -> Result<AutoRagStatusReply> {
            self.calls
                .lock()
                .push(format!("upsert:{}:{}", policy.policy_id, agents.len()));
            self.maybe_fail()?;
            let mut guard = self.records.lock();
            let mut next = policy.clone();
            let (stats, dlq_entries) = if let Some(prev) = guard.get(&next.policy_id) {
                next.created_at_ms = prev.policy.created_at_ms;
                next.preserve_secrets_from(&prev.policy);
                (prev.stats.clone(), prev.dlq_entries.clone())
            } else {
                (
                    AutoRagStats {
                        policy_id: next.policy_id.clone(),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            };
            let reply = AutoRagStatusReply {
                policy: next,
                stats,
                dlq_entries,
            };
            guard.insert(reply.policy.policy_id.clone(), reply.clone());
            // Intentionally return unmasked to prove AutoRagService masks defensively.
            Ok(reply)
        }

        fn delete_policy(&self, agents: &[Arc<AgentRecord>], policy_id: &str) -> Result<()> {
            self.calls
                .lock()
                .push(format!("delete:{policy_id}:{}", agents.len()));
            self.maybe_fail()?;
            self.records
                .lock()
                .remove(policy_id)
                .map(|_| ())
                .ok_or(Error::NotFound)
        }

        fn replay_dlq(
            &self,
            agents: &[Arc<AgentRecord>],
            policy_id: Option<&str>,
            entry_id: Option<&str>,
            limit: usize,
        ) -> Result<AutoRagDlqReplayReport> {
            self.calls.lock().push(format!(
                "replay:{}:{}:{limit}:{}",
                policy_id.unwrap_or("*"),
                entry_id.unwrap_or("*"),
                agents.len()
            ));
            self.maybe_fail()?;
            let mut guard = self.records.lock();
            let mut replayed_ids = Vec::new();
            for rec in guard.values_mut() {
                if policy_id.is_some_and(|pid| rec.policy.policy_id != pid) {
                    continue;
                }
                rec.dlq_entries.retain(|e| {
                    if replayed_ids.len() < limit
                        && entry_id.is_none_or(|wanted| e.entry_id == wanted)
                    {
                        replayed_ids.push(e.entry_id.clone());
                        false
                    } else {
                        true
                    }
                });
                rec.stats.dlq_count = rec.dlq_entries.len() as u64;
            }
            let count = replayed_ids.len();
            Ok(AutoRagDlqReplayReport {
                attempted: count,
                recovered: count,
                still_failing: 0,
                replayed_ids,
            })
        }
    }

    #[test]
    fn autorag_service_fails_closed_masks_secrets_and_forwards_all_ops() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let node = start_test_controller(dir.path());
        let exec = Arc::new(MockAutoRagExecutor::default());
        let svc = AutoRagService::with_executor(
            node.consensus(),
            "cli-admin",
            PeerRole::CliAdmin,
            exec.clone(),
        );
        let secret = "sk-unit-secret-7788";
        let req: CreateAutoRagPolicyReq = serde_json::from_str(&format!(
            r#"{{"policy_id":"rag-1","source_bucket":"docs","prefix_filter":"kb/","target_table":"rag_chunks","dense_embed":{{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"{secret}","dimensions":1536}}}}"#
        ))
        .unwrap();

        // 1. Zero online agents -> every op fails closed.
        assert!(matches!(
            svc.upsert_policy(&req),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.list_policies(),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.list_statuses(None, None),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.list_dlq(None),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.replay_dlq(Some("rag-1"), None, 10),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            svc.delete_policy("rag-1"),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(exec.calls.lock().is_empty());

        // 2. Active agent + failing executor -> fails closed and commits no audit.
        register_agent(&node, 1, "agent-active", NodeState::Active);
        let audit_before = node.store().list_audit(0, 128)?.0.len();
        *exec.fail_msg.lock() = Some("agent offline".into());
        assert!(matches!(
            svc.upsert_policy(&req),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before);

        // 3. Succeeding executor persists on agent and ALWAYS masks secrets on readback.
        *exec.fail_msg.lock() = None;
        let created = svc.upsert_policy(&req)?;
        assert!(!serde_json::to_string(&created).unwrap().contains(secret));
        assert_eq!(
            created
                .policy
                .dense_embed
                .as_ref()
                .and_then(|d| d.api_key.as_ref())
                .map(contracts::SecretString::expose_secret),
            Some("****7788")
        );
        let listed_policies = svc.list_policies()?;
        assert_eq!(listed_policies.len(), 1);
        assert!(
            !serde_json::to_string(&listed_policies)
                .unwrap()
                .contains(secret)
        );

        // Inject a DLQ entry on the agent side and verify Controller lists and replays it.
        exec.records
            .lock()
            .get_mut("rag-1")
            .unwrap()
            .dlq_entries
            .push(AutoRagDlqEntry {
                entry_id: "dlq-1".into(),
                policy_id: "rag-1".into(),
                event_type: "object.put".into(),
                bucket: "docs".into(),
                object_key: "kb/a.md".into(),
                error: "embed 503".into(),
                retry_count: 1,
                failed_at_ms: 1_700_000_000_000,
            });
        assert_eq!(svc.list_dlq(Some("rag-1"))?.len(), 1);
        let replayed = svc.replay_dlq(Some("rag-1"), None, 10)?;
        assert_eq!(
            (
                replayed.attempted,
                replayed.recovered,
                replayed.still_failing
            ),
            (1, 1, 0)
        );
        assert!(svc.list_dlq(Some("rag-1"))?.is_empty());

        svc.delete_policy("rag-1")?;
        assert!(svc.list_statuses(None, None)?.is_empty());
        assert_eq!(node.store().list_audit(0, 128)?.0.len(), audit_before + 3);

        drop(svc);
        node.shutdown()
    }
}
