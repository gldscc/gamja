use super::common::{
    MockAgentAdmin, build_single_node_cluster, free_port, replica_id, sample_agent_status,
};
use contracts::{
    agent::{NodeState, NodeStateRequest, OnlineGcRequest},
    controller::{
        AdminOpKind, AdminOpRequest, AuditEntry, AuditListRequest, HeartbeatRequest, JoinTokenSpec,
        PeerRole, verify_audit_chain,
    },
    replication::ReplicaRole,
};
use gamja_controller::{
    ControllerNode,
    store::{ControllerStore, NAMESPACE},
};
use kv::{Database, TableDefinition};
use model::{Error, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    ControllerClient, MultiplexServices, ServerConfig, pki::JoinToken, start_multiplex_tls,
};
use volume::{Limits, Store, device::Group};

#[test]
fn blake3_audit_chain_integrity_immutability_and_tamper_detection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "audit-chain-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let state_dir = cfg.state_dir.clone();
    let group_id = cfg.group_id;
    let rep_id = cfg.replica_id;
    let node = ControllerNode::start(cfg.clone())?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // 1. Issue token + enroll a live mock agent so we can also exercise audited agent admin ops!
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-audit-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let tok = JoinToken::parse(&issued.token)?;
    let (agent_cert, agent_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &tok,
        "agent-audit-1",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let agent_port = free_port();
    let agent_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, agent_port));
    let mock_agent = MockAgentAdmin::new(replica_id(20), "agent-audit-1", &agent_bind.to_string());
    let agent_server = start_multiplex_tls(
        ServerConfig::mtls(agent_bind),
        MultiplexServices::default().with_agent_admin(mock_agent.clone()),
        agent_cert.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
        agent_cert.ca_cert_pem.as_bytes(),
    )?;
    mock_agent.set_rpc_addr(agent_server.address());

    let agent_ctrl = ControllerClient::connect_mtls(
        seeds.clone(),
        agent_cert.ca_cert_pem.as_bytes(),
        agent_cert.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
    )?;
    agent_ctrl.heartbeat(&HeartbeatRequest {
        status: sample_agent_status(
            replica_id(20),
            "agent-audit-1",
            agent_server.address(),
            ReplicaRole::Primary,
            NodeState::Active,
        ),
    })?;

    // 2. Execute audited online GC + node cordon via `/v1/ctrl/admin/execute`.
    let gc_res = admin.admin_execute(&AdminOpRequest {
        actor: "sre-alice".into(),
        confirmation_digest: "confirm-gc-001".into(),
        op: AdminOpKind::TriggerOnlineGc {
            target_node_id: "agent-audit-1".into(),
            request: OnlineGcRequest::default(),
        },
    })?;
    assert!(gc_res.ok);

    let cordon_res = admin.admin_execute(&AdminOpRequest {
        actor: "sre-alice".into(),
        confirmation_digest: "confirm-cordon-002".into(),
        op: AdminOpKind::SetNodeState {
            target_node_id: "agent-audit-1".into(),
            request: NodeStateRequest {
                state: NodeState::Cordoned,
                reason: "kernel upgrade".into(),
            },
        },
    })?;
    assert!(cordon_res.ok);
    assert!(cordon_res.audit_seq > gc_res.audit_seq);

    // 3. Verify full BLAKE3 chain via paginated API and ClusterSnapshot head cursor.
    let page1 = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 2,
    })?;
    assert_eq!(page1.entries.len(), 2);
    assert!(page1.has_more);
    let page2 = admin.list_audit(&AuditListRequest {
        after_seq: page1.entries.last().unwrap().seq,
        limit: 64,
    })?;
    let mut combined = page1.entries;
    combined.extend(page2.entries);
    verify_audit_chain(&combined, Some([0; 32]))?;

    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.audit_head_seq, combined.last().unwrap().seq);
    assert_eq!(snap.audit_head_hash, combined.last().unwrap().entry_hash);
    assert_eq!(snap.agents[0].node_state, NodeState::Cordoned);

    // 4. Verify append-only immutability: no API exists to delete or clear audit entries.
    assert_eq!(node.store().verify_full_audit_chain()?, combined.len());

    // 5. Shutdown cleanly, reopen, verify chain survives restart intact.
    agent_server.shutdown()?;
    node.shutdown()?;
    {
        let reopened = ControllerStore::open(&state_dir, group_id, rep_id)?;
        assert_eq!(reopened.verify_full_audit_chain()?, combined.len());
    }

    // 6. Simulate on-disk tampering of audit entry #2 -> MUST fail closed with Error::Corruption!
    {
        let img = state_dir.join("controller.img");
        let group = Group::open(&[img])?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let db = Database::raw(store, NAMESPACE)?;
        let audit_tbl: TableDefinition<&[u8], &[u8]> = TableDefinition::new("audit_log");
        let tx = db.begin_write()?;
        let mut tbl = tx.open_table(audit_tbl)?;
        let key2 = 2u64.to_be_bytes();
        let raw = tbl
            .get(key2.as_slice())?
            .expect("entry 2 exists")
            .value()
            .to_vec();
        let mut entry: AuditEntry = serde_json::from_slice(&raw).unwrap();
        entry.detail = "TAMPERED-DETAIL".into();
        let tampered = serde_json::to_vec(&entry).unwrap();
        tbl.insert(key2.as_slice(), tampered.as_slice())?;
        drop(tbl);
        tx.commit()?;
    }

    let tampered_store = ControllerStore::open(&state_dir, group_id, rep_id)?;
    assert!(
        matches!(
            tampered_store.verify_full_audit_chain(),
            Err(Error::Corruption(_))
        ),
        "tampered audit entry must fail BLAKE3 verification with Error::Corruption"
    );
    assert!(
        matches!(tampered_store.list_audit(0, 64), Err(Error::Corruption(_))),
        "list_audit must also fail closed on tampered entries"
    );
    Ok(())
}
