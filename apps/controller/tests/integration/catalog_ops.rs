use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, build_single_node_cluster, mk_admin, peer,
    replica_id,
};
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    auto_rag::{AutoRagDlqEntry, AutoRagStats, CreateAutoRagPolicyReq},
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq,
    },
    controller::PeerRole,
    events::EventSeverity,
    security_shield::{
        RANSOMWARE_EVENT, RansomwareAlertPayload, ShieldPolicy, ShieldStatusReply,
        WORM_DELETE_PREFIX, WORM_RESTORE_KEY, WORM_SEAL_KEY,
    },
    state::RecordVisit,
    unified_view::{CreateProjectionReq, ProjectionId},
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
use serde::de::DeserializeOwned;
use std::{collections::BTreeMap, sync::Arc};
use transport::{RestoreWormRequest, SealWormRequest};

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

    // 1. Branches: parent + child, conflict on parent delete, resolve_as_of.
    let br = BranchService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let br_root = br.create_branch(&de::<CreateBranchReq>(
        r#"{"branch_id":"exp/rag-v2","scope":{"kind":"table","target":"docs_rag"}}"#,
    ))?;
    let br_child = br.create_branch(&de::<CreateBranchReq>(r#"{"branch_id":"exp/rag-v2-child","parent_branch":"exp/rag-v2","scope":{"kind":"table","target":"docs_rag"}}"#))?;
    assert!(
        br_root.status == BranchStatus::Active
            && br_child.parent_branch.as_ref().unwrap().as_str() == "exp/rag-v2"
    );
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

    // 2. Projections: create + duplicate conflict.
    let pr = ProjectionService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let p_s3 = r#"{"spec":{"projection_id":"proj-s3-lake","export_path":"/lake/parquet","source":{"kind":"s3_bucket","bucket":"ml-data","prefix":"train/"},"mode":{"kind":"read_only"},"rbac":{"owner_principal":"alice","allowed_principals":["bob"],"allow_read_roles":["reader"],"allow_write_roles":[],"read_only_for_non_owners":true},"entries":[]}}"#;
    let proj_ref = pr.create_projection(&de::<CreateProjectionReq>(p_s3))?;
    assert!(
        proj_ref.copied_bytes == 0
            && matches!(pr.create_projection(&de(p_s3)), Err(Error::Conflict(_)))
    );

    // 3. Auto-RAG: SSRF rejection, secret masking, stats & DLQ.
    let rag = AutoRagService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    assert!(matches!(rag.upsert_policy(&de::<CreateAutoRagPolicyReq>(r#"{"policy_id":"bad-ssrf","source_bucket":"docs","prefix_filter":"","target_table":"rag_tbl","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":{"endpoint_url":"http://169.254.169.254/latest/meta-data/","model":"m","dimensions":1536,"allow_local_loopback":true},"max_object_bytes":16777216,"enabled":true}"#)), Err(Error::InvalidArgument(_))));
    let cr_rag = rag.upsert_policy(&de::<CreateAutoRagPolicyReq>(&format!(r#"{{"policy_id":"docs-hybrid","source_bucket":"ml-docs","prefix_filter":"guides/","target_table":"ml_rag_chunks","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":{{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"{secret}","dimensions":1536,"allow_local_loopback":false}},"max_object_bytes":16777216,"enabled":true}}"#)))?;
    assert_eq!(
        cr_rag.policy.dense_embed.as_ref().and_then(|d| d
            .api_key
            .as_ref()
            .map(contracts::SecretString::expose_secret)),
        Some("****8877")
    );
    rag.record_status(
        Some(de::<AutoRagStats>(r#"{"policy_id":"docs-hybrid","indexed_objects":12,"indexed_chunks":60,"skipped_unchanged_chunks":14,"deleted_objects":2,"failed_events":1,"dlq_count":1,"last_sync_ms":1700000001000,"last_error":"embed 502"}"#)),
        vec![de::<AutoRagDlqEntry>(r#"{"entry_id":"dlq-1","policy_id":"docs-hybrid","event_type":"object.put","bucket":"ml-docs","object_key":"guides/intro.md","error":"embed 502","retry_count":1,"failed_at_ms":1700000001000}"#)],
    )?;

    // 4. Ransomware Shield: Agent RBAC, policy, alert, WORM immutability, quarantine & restore.
    let api1 = ApiCaller::new(&node);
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
    // Fail-closed: WORM seal with zero online storage agents MUST fail with 503.
    api1.run_cases(
        &admin,
        r#"
/v1/ctrl/ops/shield/worm/seal | 503 | {"lock_id":"worm-no-agent","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}
"#,
    );
    // Enroll a live mTLS storage agent exposing `__gamja_shield` so WORM ops execute end-to-end.
    let admin_client = mk_admin(seeds.clone(), &init)?;
    let shield_state = Arc::new(MockWormShieldState::default());
    let mut mock_agent = EnrolledMockAgent::start_with_state(
        &admin_client,
        &seeds,
        MockAgentAdmin::new(replica_id(2), "agent-worm-1", "127.0.0.1:0"),
        Some(shield_state.clone()),
    )?;
    mock_agent.heartbeat()?;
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

    // 5. Restart once -> verify ALL 4 catalogs survive snapshot/reopen.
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

    // 6. Post-restart HTTP-over-mTLS RBAC (Agent 403) + Admin CRUD/DLQ/Cleanup across all 4 domains.
    api.run_cases(&agent, &format!(r#"
/v1/ctrl/ops/branches/create | 403 | {{"branch_id":"a-fail","scope":{{"kind":"bucket","target":"b1"}}}}
/v1/ctrl/ops/projections/create | 403 | {p_s3}
/v1/ctrl/ops/autorag/upsert | 403 | {{"policy_id":"a-fail","source_bucket":"b1","prefix_filter":"","target_table":"t1","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}}
"#));
    let al = api.call(&agent, "/v1/ctrl/ops/autorag/list", vec![]);
    assert!(al.status == 200 && !String::from_utf8_lossy(&al.body).contains(secret));

    api.run_cases(&admin, r#"
/v1/ctrl/ops/branches/create | 200 | {"branch_id":"bucket-exp","scope":{"kind":"bucket","target":"ml-data"}} | {"branch_id":"bucket-exp"}
/v1/ctrl/ops/branches/list | 200 | - | [{},{},{}]
/v1/ctrl/ops/branches/diff | 200 | {"source_branch":"bucket-exp","target_branch":"main","limit":100}
/v1/ctrl/ops/branches/merge | 200 | {"source_branch":"bucket-exp","target_branch":"main","strategy":"fail_on_conflict"}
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
    // Fail-closed: stopping the storage agent must make restore fail instead of returning 200.
    mock_agent.stop_server();
    let failed_restore = api.post(
        &admin,
        "/v1/ctrl/ops/shield/worm/restore",
        r#"{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}"#,
    );
    assert_ne!(failed_restore.status, 200);
    drop((api, br2, pr2, rag2, sh2));
    node.shutdown()
}
