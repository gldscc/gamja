use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, build_single_node_cluster, enroll_peer, mk_admin,
    peer, replica_id,
};
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    auto_rag::{
        AUTO_RAG_KEY_LIST_DLQ, AUTO_RAG_KEY_LIST_DLQ_PREFIX, AUTO_RAG_KEY_LIST_POLICIES,
        AUTO_RAG_KEY_POLICY_PREFIX, AUTO_RAG_KEY_REPLAY_DLQ, AUTO_RAG_KEY_REPLAY_DLQ_PREFIX,
        AUTO_RAG_KEY_STATUS_PREFIX, AUTO_RAG_STATE_NS, AutoRagDlqEntry, AutoRagPolicy,
        AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq,
    },
    branch::{
        AsOfPoint, BRANCH_KEY_CREATE_PREFIX, BRANCH_KEY_DELETE_ID_PREFIX, BRANCH_KEY_DIFF_PREFIX,
        BRANCH_KEY_GET_PREFIX, BRANCH_KEY_LIST, BRANCH_KEY_LIST_PREFIX, BRANCH_KEY_MERGE_PREFIX,
        BRANCH_KEY_RESOLVE_AS_OF_PREFIX, BRANCH_STATE_NS, BranchDiffEntry, BranchDiffKind,
        BranchId, BranchPort, BranchRef, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    controller::PeerRole,
    events::EventSeverity,
    projection::{
        CreateProjectionReq, PROJECTION_KEY_CREATE, PROJECTION_KEY_DELETE_ID_PREFIX,
        PROJECTION_KEY_GET_PREFIX, PROJECTION_KEY_LIST, PROJECTION_STATE_NS, ProjectionId,
        ProjectionRef,
    },
    security_shield::{
        RANSOMWARE_EVENT, RansomwareAlertPayload, SHIELD_STATE_NS, ShieldPolicy, ShieldStatusReply,
        WORM_DELETE_PREFIX, WORM_RESTORE_KEY, WORM_SEAL_KEY,
    },
    state::RecordVisit,
};
use gamja_controller::{
    ControllerNode,
    store::ControllerCommand,
    svc::{
        autorag::AutoRagService, branch::BranchService, projection::ProjectionService,
        shield::ShieldService,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, sync::Arc};
use transport::{ClientConfig, RestoreWormRequest, SealWormRequest, StateClient, StateServices};

fn enc_json<T: Serialize>(v: &T) -> Result<Option<StateValue>> {
    Ok(Some(StateValue::from(
        serde_json::to_vec(v).map_err(Error::backend)?,
    )))
}

#[derive(Default)]
struct MockWormShieldState {
    locks: Mutex<BTreeMap<String, u64>>,
    restores: Mutex<Vec<String>>,
}

impl StateStore for MockWormShieldState {
    fn load(&self, _key: &str) -> Result<Option<StateValue>> {
        Ok(None)
    }
    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            WORM_SEAL_KEY => {
                let req: SealWormRequest = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid SealWormRequest".into()))?;
                req.validate()?;
                let lock_id = req.lock_id.unwrap_or_else(|| {
                    format!(
                        "worm-{}-{}",
                        req.target.base_generation, req.target.snapshot_id
                    )
                });
                let retain_until_ms = req.retain_until_ms.unwrap_or(u64::MAX);
                let mut guard = self.locks.lock();
                if guard.contains_key(&lock_id) {
                    return Err(Error::Conflict("worm lock exists".into()));
                }
                guard.insert(lock_id, retain_until_ms);
                Ok(())
            }
            WORM_RESTORE_KEY => {
                let req: RestoreWormRequest = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid RestoreWormRequest".into()))?;
                req.validate()?;
                if !self.locks.lock().contains_key(&req.lock_id) {
                    return Err(Error::NotFound);
                }
                self.restores.lock().push(req.lock_id);
                Ok(())
            }
            _ => Err(Error::InvalidArgument("unsupported shield key".into())),
        }
    }
    fn remove(&self, key: &str) -> Result<()> {
        let Some(lock_id) = key.strip_prefix(WORM_DELETE_PREFIX) else {
            return Err(Error::InvalidArgument("unsupported remove key".into()));
        };
        let mut guard = self.locks.lock();
        let Some(&retain_until_ms) = guard.get(lock_id) else {
            return Err(Error::NotFound);
        };
        if model::time::now_ms() < retain_until_ms {
            return Err(Error::Unauthorized);
        }
        guard.remove(lock_id);
        Ok(())
    }
    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
            next_cursor: None,
        })
    }
    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

struct MockAgentBranchInner {
    next_gen: u64,
    branches: BTreeMap<String, BranchRef>,
    diff_entries: BTreeMap<String, Vec<BranchDiffEntry>>,
}

struct MockAgentBranchState {
    inner: Mutex<MockAgentBranchInner>,
}

impl Default for MockAgentBranchState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(MockAgentBranchInner {
                next_gen: 1,
                branches: BTreeMap::new(),
                diff_entries: BTreeMap::new(),
            }),
        }
    }
}

impl MockAgentBranchState {
    fn seed_diff(&self, branch_id: &str, entries: Vec<BranchDiffEntry>) {
        let mut g = self.inner.lock();
        if let Some(b) = g.branches.get_mut(branch_id) {
            b.overlay_key_count = entries.len() as u64;
        }
        g.diff_entries.insert(branch_id.to_owned(), entries);
    }
}

impl StateStore for MockAgentBranchState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        let mut g = self.inner.lock();
        if key == BRANCH_KEY_LIST {
            let list: Vec<BranchRef> = g.branches.values().cloned().collect();
            return enc_json(&list);
        }
        if let Some(scope_raw) = key.strip_prefix(BRANCH_KEY_LIST_PREFIX) {
            let scope: BranchScope = serde_json::from_str(scope_raw).map_err(Error::backend)?;
            let list: Vec<BranchRef> = g
                .branches
                .values()
                .filter(|b| b.scope == scope)
                .cloned()
                .collect();
            return enc_json(&list);
        }
        if let Some(id) = key.strip_prefix(BRANCH_KEY_GET_PREFIX) {
            if id == "main" {
                return enc_json(&BranchRef {
                    branch_id: BranchId::main(),
                    parent_branch: None,
                    scope: BranchScope::Namespace("main".into()),
                    base_generation: g.next_gen,
                    base_timestamp_ms: 0,
                    created_at_ms: 0,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                });
            }
            return match g.branches.get(id) {
                Some(b) => enc_json(b),
                None => Ok(None),
            };
        }
        if let Some(as_of_raw) = key.strip_prefix(BRANCH_KEY_RESOLVE_AS_OF_PREFIX) {
            let as_of: AsOfPoint = serde_json::from_str(as_of_raw).map_err(Error::backend)?;
            let resolved = match as_of {
                AsOfPoint::Latest => g.next_gen,
                AsOfPoint::Generation(gen_n) if gen_n <= g.next_gen => gen_n,
                AsOfPoint::Generation(_) => return Err(Error::NotFound),
                AsOfPoint::TimestampMs(_) => g.next_gen,
            };
            return enc_json(&resolved);
        }
        if let Some(req_raw) = key.strip_prefix(BRANCH_KEY_CREATE_PREFIX) {
            let req: CreateBranchReq = serde_json::from_str(req_raw).map_err(Error::backend)?;
            req.validate()?;
            if g.branches.contains_key(req.branch_id.as_str()) {
                return Err(Error::Conflict("branch exists".into()));
            }
            if let Some(parent) = &req.parent_branch
                && !parent.is_main()
                && !g.branches.contains_key(parent.as_str())
            {
                return Err(Error::NotFound);
            }
            let base_gen = g.next_gen;
            g.next_gen += 1;
            let now = model::time::now_ms();
            let bref = BranchRef {
                branch_id: req.branch_id.clone(),
                parent_branch: req.parent_branch,
                scope: req.scope,
                base_generation: base_gen,
                base_timestamp_ms: now,
                created_at_ms: now,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            g.branches
                .insert(bref.branch_id.as_str().to_owned(), bref.clone());
            return enc_json(&bref);
        }
        if let Some(req_raw) = key.strip_prefix(BRANCH_KEY_DIFF_PREFIX) {
            let req: DiffBranchReq = serde_json::from_str(req_raw).map_err(Error::backend)?;
            if !req.source_branch.is_main() && !g.branches.contains_key(req.source_branch.as_str())
            {
                return Err(Error::NotFound);
            }
            let entries = g
                .diff_entries
                .get(req.source_branch.as_str())
                .cloned()
                .unwrap_or_default();
            return enc_json(&entries);
        }
        if let Some(req_raw) = key.strip_prefix(BRANCH_KEY_MERGE_PREFIX) {
            let req: MergeBranchReq = serde_json::from_str(req_raw).map_err(Error::backend)?;
            let merged_keys = g
                .diff_entries
                .remove(req.source_branch.as_str())
                .map(|v| v.len() as u64)
                .unwrap_or(0);
            let src = g
                .branches
                .get_mut(req.source_branch.as_str())
                .ok_or(Error::NotFound)?;
            if src.status != BranchStatus::Active {
                return Err(Error::Conflict("source not active".into()));
            }
            src.status = BranchStatus::Merged;
            g.next_gen += 1;
            return enc_json(&MergeReport {
                source_branch: req.source_branch,
                target_branch: req.target_branch,
                strategy: req.strategy,
                merged_keys,
                deleted_keys: 0,
                overwritten_keys: 0,
                conflicts: Vec::new(),
                committed_generation: Some(g.next_gen),
                merged_at_ms: model::time::now_ms(),
            });
        }
        Err(Error::InvalidArgument("unsupported branch key".into()))
    }
    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }
    fn save(&self, _key: &str, _bytes: &[u8]) -> Result<()> {
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        let id = key
            .strip_prefix(BRANCH_KEY_DELETE_ID_PREFIX)
            .ok_or(Error::InvalidArgument("bad branch delete key".into()))?;
        let mut g = self.inner.lock();
        if !g.branches.contains_key(id) {
            return Err(Error::NotFound);
        }
        if g.branches.values().any(|other| {
            other.branch_id.as_str() != id
                && other.status == BranchStatus::Active
                && other
                    .parent_branch
                    .as_ref()
                    .is_some_and(|p| p.as_str() == id)
        }) {
            return Err(Error::Conflict("active child branch exists".into()));
        }
        g.branches.remove(id);
        Ok(())
    }
    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
            next_cursor: None,
        })
    }
    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct MockAgentProjectionState {
    projections: Mutex<BTreeMap<String, ProjectionRef>>,
}

impl StateStore for MockAgentProjectionState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        let g = self.projections.lock();
        if key == PROJECTION_KEY_LIST {
            let list: Vec<ProjectionRef> = g.values().cloned().collect();
            return enc_json(&list);
        }
        if let Some(id) = key.strip_prefix(PROJECTION_KEY_GET_PREFIX) {
            return match g.get(id) {
                Some(p) => enc_json(p),
                None => Ok(None),
            };
        }
        Err(Error::InvalidArgument("unsupported projection key".into()))
    }
    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if key != PROJECTION_KEY_CREATE {
            return Err(Error::InvalidArgument("unsupported projection save".into()));
        }
        let req: CreateProjectionReq = serde_json::from_slice(bytes).map_err(Error::backend)?;
        req.validate()?;
        let mut g = self.projections.lock();
        if g.contains_key(req.spec.projection_id.as_str()) {
            return Err(Error::Conflict("projection exists".into()));
        }
        let pref = ProjectionRef {
            projection_id: req.spec.projection_id.clone(),
            export_path: req.spec.export_path,
            source: req.spec.source,
            mode: req.spec.mode,
            rbac: req.spec.rbac,
            file_count: req.spec.entries.len() as u64,
            dir_count: 1,
            total_bytes: 0,
            copied_bytes: 0,
            created_at_ms: model::time::now_ms(),
        };
        g.insert(pref.projection_id.as_str().to_owned(), pref);
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        let id = key
            .strip_prefix(PROJECTION_KEY_DELETE_ID_PREFIX)
            .ok_or(Error::InvalidArgument("bad projection remove".into()))?;
        self.projections
            .lock()
            .remove(id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }
    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
            next_cursor: None,
        })
    }
    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct MockAgentAutoRagState {
    records: Mutex<BTreeMap<String, AutoRagStatusReply>>,
}

impl MockAgentAutoRagState {
    fn seed_stats_and_dlq(&self, policy_id: &str, stats: AutoRagStats, dlq: Vec<AutoRagDlqEntry>) {
        let mut g = self.records.lock();
        if let Some(rec) = g.get_mut(policy_id) {
            rec.stats = stats;
            rec.dlq_entries = dlq;
        }
    }
}

impl StateStore for MockAgentAutoRagState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        let g = self.records.lock();
        if key == AUTO_RAG_KEY_LIST_POLICIES {
            let list: Vec<AutoRagPolicy> = g.values().map(|r| r.policy.masked()).collect();
            return enc_json(&list);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_STATUS_PREFIX) {
            return match g.get(pid) {
                Some(r) => enc_json(&AutoRagStatusReply {
                    policy: r.policy.masked(),
                    stats: r.stats.clone(),
                    dlq_entries: r.dlq_entries.clone(),
                }),
                None => Ok(None),
            };
        }
        if key == AUTO_RAG_KEY_LIST_DLQ {
            let all: Vec<AutoRagDlqEntry> =
                g.values().flat_map(|r| r.dlq_entries.clone()).collect();
            return enc_json(&all);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_LIST_DLQ_PREFIX) {
            let entries: Vec<AutoRagDlqEntry> = g
                .get(pid)
                .map(|r| r.dlq_entries.clone())
                .unwrap_or_default();
            return enc_json(&entries);
        }
        Ok(None)
    }
    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX) {
            let mut next: AutoRagPolicy = serde_json::from_slice(bytes).map_err(Error::backend)?;
            assert_eq!(next.policy_id, pid);
            let mut g = self.records.lock();
            let (stats, dlq_entries) = if let Some(prev) = g.get(pid) {
                next.created_at_ms = prev.policy.created_at_ms;
                next.preserve_secrets_from(&prev.policy);
                (prev.stats.clone(), prev.dlq_entries.clone())
            } else {
                (
                    AutoRagStats {
                        policy_id: pid.to_owned(),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            };
            next.validate()?;
            g.insert(
                pid.to_owned(),
                AutoRagStatusReply {
                    policy: next,
                    stats,
                    dlq_entries,
                },
            );
            return Ok(());
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_REPLAY_DLQ_PREFIX) {
            let body: serde_json::Value = serde_json::from_slice(bytes).map_err(Error::backend)?;
            let eid = body.get("entry_id").and_then(|v| v.as_str());
            let mut g = self.records.lock();
            let rec = g.get_mut(pid).ok_or(Error::NotFound)?;
            rec.dlq_entries
                .retain(|e| eid.is_some_and(|wanted| e.entry_id != wanted));
            rec.stats.dlq_count = rec.dlq_entries.len() as u64;
            return Ok(());
        }
        if key == AUTO_RAG_KEY_REPLAY_DLQ {
            let mut g = self.records.lock();
            for rec in g.values_mut() {
                rec.dlq_entries.clear();
                rec.stats.dlq_count = 0;
            }
            return Ok(());
        }
        Err(Error::InvalidArgument("unsupported autorag save".into()))
    }
    fn remove(&self, key: &str) -> Result<()> {
        let pid = key
            .strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX)
            .ok_or(Error::InvalidArgument("bad autorag remove".into()))?;
        self.records
            .lock()
            .remove(pid)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }
    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
            next_cursor: None,
        })
    }
    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

fn de<T: DeserializeOwned>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap()
}

#[test]
fn branches_projections_autorag_and_shield_lifecycle_reopen_and_rbac() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "catalog-ops-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let mut node = ControllerNode::start(cfg.clone())?;
    let (agent, admin, secret) = (
        peer(PeerRole::Agent, "agent-1"),
        peer(PeerRole::Console, "console-1"),
        "sk-ctrl-super-secret-8877",
    );
    let p_s3 = r#"{"spec":{"projection_id":"proj-s3-lake","export_path":"/lake/parquet","source":{"kind":"s3_bucket","bucket":"ml-data","prefix":"train/"},"mode":{"kind":"read_only"},"rbac":{"owner_principal":"alice","allowed_principals":["bob"],"allow_read_roles":["reader"],"allow_write_roles":[],"read_only_for_non_owners":true},"entries":[]}}"#;

    // 0. Fail-closed: with ZERO online storage agents, ALL 4 agent-backed domains return 503!
    let api1 = ApiCaller::new(&node);
    api1.run_cases(
        &admin,
        &format!(
            r#"
/v1/ctrl/ops/branches/list | 503 | -
/v1/ctrl/ops/branches/create | 503 | {{"branch_id":"no-agent","scope":{{"kind":"bucket","target":"b1"}}}}
/v1/ctrl/ops/projections/list | 503 | -
/v1/ctrl/ops/projections/create | 503 | {p_s3}
/v1/ctrl/ops/autorag/list | 503 | -
/v1/ctrl/ops/autorag/upsert | 503 | {{"policy_id":"no-agent","source_bucket":"bucket-no-agent","target_table":"table_no_agent"}}
/v1/ctrl/ops/shield/worm/seal | 503 | {{"lock_id":"worm-no-agent","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}}
"#
        ),
    );

    // Enroll a live mTLS storage agent hosting ALL 4 real state namespaces AND a Console mTLS peer.
    let admin_client = mk_admin(seeds.clone(), &init)?;
    let branch_state = Arc::new(MockAgentBranchState::default());
    let proj_state = Arc::new(MockAgentProjectionState::default());
    let rag_state = Arc::new(MockAgentAutoRagState::default());
    let shield_state = Arc::new(MockWormShieldState::default());
    let state_services = StateServices::new()
        .with_namespace(BRANCH_STATE_NS, branch_state.clone())
        .with_namespace(PROJECTION_STATE_NS, proj_state.clone())
        .with_namespace(AUTO_RAG_STATE_NS, rag_state.clone())
        .with_namespace(SHIELD_STATE_NS, shield_state.clone());
    let mut mock_agent = EnrolledMockAgent::start_with_state_services(
        &admin_client,
        &seeds,
        MockAgentAdmin::new(replica_id(2), "agent-ssot-1", "127.0.0.1:0"),
        Some(state_services),
    )?;
    mock_agent.heartbeat()?;
    let (con_cert, con_kp, _) =
        enroll_peer(&admin_client, &seeds, PeerRole::Console, "console-ssot")?;
    let console_branch_client = StateClient::with_tls(
        ClientConfig::mtls(mock_agent.rpc_addr()),
        BRANCH_STATE_NS,
        con_cert.ca_cert_pem.as_bytes(),
        con_cert.cert_pem.as_bytes(),
        con_kp.key_pem.as_bytes(),
    )?;
    let console_proj_client = StateClient::with_tls(
        ClientConfig::mtls(mock_agent.rpc_addr()),
        PROJECTION_STATE_NS,
        con_cert.ca_cert_pem.as_bytes(),
        con_cert.cert_pem.as_bytes(),
        con_kp.key_pem.as_bytes(),
    )?;
    let console_rag_client = StateClient::with_tls(
        ClientConfig::mtls(mock_agent.rpc_addr()),
        AUTO_RAG_STATE_NS,
        con_cert.ca_cert_pem.as_bytes(),
        con_cert.cert_pem.as_bytes(),
        con_kp.key_pem.as_bytes(),
    )?;

    // 1. Branches: Controller creates parent + child on live agent -> Console sees exact same SSOT!
    let br = BranchService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let br_root = br.create_branch(&de::<CreateBranchReq>(
        r#"{"branch_id":"exp/rag-v2","scope":{"kind":"table","target":"docs_rag"}}"#,
    ))?;
    let br_child = br.create_branch(&de::<CreateBranchReq>(
        r#"{"branch_id":"exp/rag-v2-child","parent_branch":"exp/rag-v2","scope":{"kind":"table","target":"docs_rag"}}"#,
    ))?;
    assert!(
        br_root.status == BranchStatus::Active
            && br_child.parent_branch.as_ref().unwrap().as_str() == "exp/rag-v2"
    );
    let console_branches: Vec<BranchRef> =
        serde_json::from_slice(&console_branch_client.load(BRANCH_KEY_LIST)?.unwrap()).unwrap();
    assert_eq!(console_branches.len(), 2);
    assert!(matches!(
        br.delete_branch(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/rag-v2")?
        }),
        Err(Error::Conflict(_))
    ));
    assert!(
        br.resolve_as_of(AsOfPoint::Latest)? >= 2
            && br.resolve_as_of(AsOfPoint::Generation(1))? == 1
            && matches!(
                br.resolve_as_of(AsOfPoint::Generation(999_999)),
                Err(Error::NotFound)
            )
            && br.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))? >= 1
    );

    // 2. Projections: Controller creates on live agent -> Console sees exact same projection!
    let pr = ProjectionService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let proj_ref = pr.create_projection(&de::<CreateProjectionReq>(p_s3))?;
    assert!(
        proj_ref.copied_bytes == 0
            && matches!(pr.create_projection(&de(p_s3)), Err(Error::Conflict(_)))
    );
    let console_projs: Vec<ProjectionRef> =
        serde_json::from_slice(&console_proj_client.load(PROJECTION_KEY_LIST)?.unwrap()).unwrap();
    assert_eq!(console_projs, vec![proj_ref.clone()]);

    // 3. Auto-RAG: SSRF rejection, masked secret readback, live agent stats & DLQ shared with Console!
    let rag = AutoRagService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    assert!(matches!(rag.upsert_policy(&de::<CreateAutoRagPolicyReq>(r#"{"policy_id":"bad-ssrf","source_bucket":"docs","prefix_filter":"","target_table":"rag_tbl","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":{"endpoint_url":"http://169.254.169.254/latest/meta-data/","model":"m","dimensions":1536,"allow_local_loopback":true},"max_object_bytes":16777216,"enabled":true}"#)), Err(Error::InvalidArgument(_))));
    let cr_rag = rag.upsert_policy(&de::<CreateAutoRagPolicyReq>(&format!(
        r#"{{"policy_id":"docs-hybrid","source_bucket":"ml-docs","prefix_filter":"guides/","target_table":"ml_rag_chunks","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":{{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"{secret}","dimensions":1536,"allow_local_loopback":false}},"max_object_bytes":16777216,"enabled":true}}"#
    )))?;
    assert_eq!(
        cr_rag.policy.dense_embed.as_ref().and_then(|d| d
            .api_key
            .as_ref()
            .map(contracts::SecretString::expose_secret)),
        Some("****8877")
    );
    let console_rags: Vec<AutoRagPolicy> = serde_json::from_slice(
        &console_rag_client
            .load(AUTO_RAG_KEY_LIST_POLICIES)?
            .unwrap(),
    )
    .unwrap();
    assert_eq!(console_rags.len(), 1);
    assert_eq!(console_rags[0].policy_id, "docs-hybrid");
    rag_state.seed_stats_and_dlq(
        "docs-hybrid",
        de::<AutoRagStats>(r#"{"policy_id":"docs-hybrid","indexed_objects":12,"indexed_chunks":60,"skipped_unchanged_chunks":14,"deleted_objects":2,"failed_events":1,"dlq_count":1,"last_sync_ms":1700000001000,"last_error":"embed 502"}"#),
        vec![de::<AutoRagDlqEntry>(r#"{"entry_id":"dlq-1","policy_id":"docs-hybrid","event_type":"object.put","bucket":"ml-docs","object_key":"guides/intro.md","error":"embed 502","retry_count":1,"failed_at_ms":1700000001000}"#)],
    );

    // 4. Ransomware Shield: Agent RBAC, policy, alert, WORM immutability, quarantine & restore.
    let pol_raw = r#"{"enabled":true,"compression_ratio_floor":0.94,"min_burst_ops":16,"min_burst_bytes":524288,"window_secs":45,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":7200,"exempt_principals":["svc:velero"],"exempt_buckets":["cold-backups"]}"#;
    let upd_pol: ShieldPolicy = de(pol_raw);
    api1.run_cases(
        &agent,
        r#"
/v1/ctrl/ops/shield/policy | 403 | {"enabled":true}
/v1/ctrl/ops/shield/status | 200 | -
"#,
    );
    let evt = de::<RansomwareAlertPayload>(r#"{"principal_id":"user:mallory","bucket":"finance","burst_ops":40,"burst_bytes":2097152,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":42,"sample_keys":["ledger.csv.locked"],"detected_at_ms":1700000000000,"overwrite_ops":20,"delete_ops":0,"extension_mutated_ops":20,"ransom_note_detected":false}"#).to_cloud_event("evt-rw-1", "gamja-gw-s3/node-1")?;
    assert!(evt.event_type == RANSOMWARE_EVENT && evt.severity == EventSeverity::Critical);
    node.consensus()
        .propose(ControllerCommand::RecordOutboxEvent {
            event: Box::new(evt),
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap()
        .into_result()?;
    api1.run_cases(&admin, &format!(r#"
/v1/ctrl/ops/shield/policy | 200 | {pol_raw}
/v1/ctrl/ops/shield/worm/seal | 200 | {{"lock_id":"worm-active-42","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}} | {{"lock_id":"worm-active-42"}}
/v1/ctrl/ops/shield/worm/seal | 409 | {{"lock_id":"worm-active-42","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}}
/v1/ctrl/ops/shield/worm/delete | 403 | {{"lock_id":"worm-active-42"}}
/v1/ctrl/ops/shield/worm/seal | 200 | {{"lock_id":"worm-expired-1","scope":"bucket:scratch","snapshot_id":"old","base_generation":10,"retain_secs":10,"sealed_at_ms":1000,"retain_until_ms":2000,"principal_id":"user:eve","reason":"old"}}
/v1/ctrl/ops/shield/quarantine | 200 | {{"principal_id":"user:mallory","reason":"burst","incident_id":"inc-1","worm_lock_id":"worm-active-42"}} | {{"principal_id":"user:mallory"}}
/v1/ctrl/ops/shield/worm/restore | 200 | {{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}} | {{"restored":true}}
"#));
    assert_eq!(shield_state.restores.lock().as_slice(), ["worm-active-42"]);

    // 5. Restart controller -> verify ALL 4 catalogs survive cleanly via agent SSOT + Raft!
    drop((api1, br, pr, rag));
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;
    let (api, br2, pr2, rag2, sh2) = (
        ApiCaller::new(&node),
        BranchService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin),
        ProjectionService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin),
        AutoRagService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin),
        ShieldService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin),
    );
    assert!(
        br2.list_branches(Some(&BranchScope::Table("docs_rag".into())))?
            .len()
            == 2
            && br2.get_branch(&BranchId::parse("exp/rag-v2")?)? == br_root
            && br2.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))? >= 1
    );
    assert_eq!(
        pr2.get_projection(&ProjectionId::parse("proj-s3-lake")?)?,
        proj_ref
    );
    let rl = rag2.list_statuses(None, None)?;
    assert!(
        rl.len() == 1
            && rl[0].stats.indexed_chunks == 60
            && rl[0].dlq_entries.len() == 1
            && !serde_json::to_string(&rl).unwrap().contains(secret)
    );
    let st = sh2.status()?;
    assert!(
        st.policy == upd_pol
            && st.suspected_alerts_total == 1
            && st.active_worm_locks.len() == 2
            && st.quarantined_principals.len() == 1
    );

    // 6. Post-restart HTTP-over-mTLS RBAC (Agent 403) + Admin CRUD/Real-Diff/Merge/DLQ/Cleanup.
    api.run_cases(&agent, &format!(r#"
/v1/ctrl/ops/branches/create | 403 | {{"branch_id":"a-fail","scope":{{"kind":"bucket","target":"b1"}}}}
/v1/ctrl/ops/projections/create | 403 | {p_s3}
/v1/ctrl/ops/autorag/upsert | 403 | {{"policy_id":"a-fail","source_bucket":"b1","prefix_filter":"","target_table":"t1","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}}
"#));
    let al = api.call(&agent, "/v1/ctrl/ops/autorag/list", vec![]);
    assert!(al.status == 200 && !String::from_utf8_lossy(&al.body).contains(secret));

    // Seed real diff on `bucket-exp` after creating it, proving Controller returns real non-empty diff & merge!
    api.run_cases(
        &admin,
        r#"
/v1/ctrl/ops/branches/create | 200 | {"branch_id":"bucket-exp","scope":{"kind":"bucket","target":"ml-data"}} | {"branch_id":"bucket-exp"}
"#,
    );
    branch_state.seed_diff(
        "bucket-exp",
        vec![BranchDiffEntry {
            key_hex: "6b31".into(),
            kind: BranchDiffKind::Added,
            source_size: Some(42),
            target_size: None,
        }],
    );
    api.run_cases(&admin, r#"
/v1/ctrl/ops/branches/list | 200 | - | [{},{},{}]
/v1/ctrl/ops/branches/diff | 200 | {"source_branch":"bucket-exp","target_branch":"main","limit":100} | [{"key_hex":"6b31","kind":"added","source_size":42}]
/v1/ctrl/ops/branches/merge | 200 | {"source_branch":"bucket-exp","target_branch":"main","strategy":"fail_on_conflict"} | {"merged_keys":1}
/v1/ctrl/ops/branches/delete | 200 | {"branch_id":"exp/rag-v2-child"}
/v1/ctrl/ops/branches/delete | 200 | {"branch_id":"exp/rag-v2"}
/v1/ctrl/ops/projections/create | 200 | {"spec":{"projection_id":"proj-oci-model","export_path":"/models/llama","source":{"kind":"oci_repository_tag","repository":"team-a/llama3","reference":"latest"},"mode":{"kind":"cow_branch_overlay","branch_id":"exp/model-mount"},"rbac":{"owner_principal":"alice","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true},"entries":[]}}
/v1/ctrl/ops/projections/list | 200 | - | [{},{}]
/v1/ctrl/ops/projections/get | 200 | {"projection_id":"proj-oci-model"} | {"projection_id":"proj-oci-model"}
/v1/ctrl/ops/projections/delete | 200 | {"projection_id":"proj-s3-lake"}
/v1/ctrl/ops/projections/delete | 200 | {"projection_id":"proj-oci-model"}
/v1/ctrl/ops/autorag/dlq | 200 | {"policy_id":"docs-hybrid"} | [{"entry_id":"dlq-1"}]
/v1/ctrl/ops/autorag/replay | 200 | {"policy_id":"docs-hybrid"} | {"recovered":1}
/v1/ctrl/ops/autorag/upsert | 200 | {"policy_id":"docs-bm25","source_bucket":"ml-docs","prefix_filter":"","target_table":"ml_bm25","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"max_object_bytes":16777216,"enabled":true}
/v1/ctrl/ops/autorag/delete | 200 | {"policy_id":"docs-hybrid"}
/v1/ctrl/ops/autorag/delete | 200 | {"policy_id":"docs-bm25"}
/v1/ctrl/ops/shield/worm/delete | 403 | {"lock_id":"worm-active-42"}
/v1/ctrl/ops/shield/worm/delete | 200 | {"lock_id":"worm-expired-1"}
/v1/ctrl/ops/shield/unquarantine | 200 | {"principal_id":"user:mallory"} | {"unquarantined":true}
"#);
    let fin: ShieldStatusReply =
        serde_json::from_slice(&api.call(&admin, "/v1/ctrl/ops/shield/status", vec![]).body)
            .unwrap();
    assert!(
        pr2.list_projections()?.is_empty()
            && rag2.list_statuses(None, None)?.is_empty()
            && fin.active_worm_locks.len() == 1
            && fin.quarantined_principals.is_empty()
            && fin.suspected_alerts_total == 1
    );

    // 7. Fail-closed: stopping the storage agent must make EVERY agent-backed domain fail closed!
    mock_agent.stop_server();
    for (path, body) in [
        ("/v1/ctrl/ops/branches/list", ""),
        (
            "/v1/ctrl/ops/branches/diff",
            r#"{"source_branch":"bucket-exp","target_branch":"main","limit":10}"#,
        ),
        ("/v1/ctrl/ops/projections/list", ""),
        ("/v1/ctrl/ops/autorag/list", ""),
        (
            "/v1/ctrl/ops/shield/worm/restore",
            r#"{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}"#,
        ),
    ] {
        let resp = api.post(&admin, path, body);
        assert_ne!(resp.status, 200, "{path} must fail closed when agent stops");
    }
    drop((api, br2, pr2, rag2, sh2));
    node.shutdown()
}
