use super::common::build_single_node_cluster;
use contracts::{
    controller::PeerRole,
    events::{CloudEvent, EventSeverity},
    security_shield::{
        QuarantinedPrincipal, RANSOMWARE_SUSPECTED_EVENT_TYPE, RansomwareAlertPayload,
        ShieldPolicy, ShieldStatusReply, WormLockRecord,
    },
};
use gamja_controller::{
    ControllerNode, api, shield_ctrl::ControllerShieldService, store::ControllerCommand,
};
use model::Result;
use transport::{
    ControllerHttpRequest, DeleteWormRequest, QuarantineRequest, RestoreWormReply,
    RestoreWormRequest, SealWormRequest, UnquarantineReply, UnquarantineRequest,
    pki::PeerPrincipal,
};

#[test]
fn controller_shield_persistence_worm_immutability_and_ops_api() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, _init) = build_single_node_cluster(dir.path(), "shield-ctrl-cluster")?;
    let mut node = ControllerNode::start(cfg.clone())?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let handler = api::build_handler(node.consensus().clone());

    let agent_peer = PeerPrincipal {
        fingerprint: [1u8; 16],
        node_id: "agent-1".into(),
        role: PeerRole::Agent,
    };
    let admin_peer = PeerPrincipal {
        fingerprint: [2u8; 16],
        node_id: "console-1".into(),
        role: PeerRole::Console,
    };

    // 1. Agent peer is forbidden from shield mutations (403), but allowed to read status (200).
    let forbidden_policy = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/policy".into(),
        body: serde_json::to_vec(&ShieldPolicy::default()).unwrap(),
        peer: Some(agent_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(forbidden_policy.status, 403);

    let agent_status = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/status".into(),
        body: Vec::new(),
        peer: Some(agent_peer),
        fingerprint: None,
    }));
    assert_eq!(agent_status.status, 200);

    // 2. Update ShieldPolicy via /v1/ctrl/ops/shield/policy.
    let updated_policy = ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.94,
        min_burst_ops: 16,
        min_burst_bytes: 512 * 1024,
        window_secs: 45,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 7200,
        exempt_principals: vec!["svc:velero-backup".into()],
        exempt_buckets: vec!["cold-backups".into()],
    };
    let policy_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/policy".into(),
        body: serde_json::to_vec(&updated_policy).unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(policy_resp.status, 200);

    // 3. Record an io.gamja.security.ransomware_suspected event -> increments suspected_alerts_total.
    let payload = RansomwareAlertPayload {
        principal_id: "user:mallory".into(),
        bucket: "finance".into(),
        burst_ops: 40,
        burst_bytes: 2 * 1024 * 1024,
        observed_ratio_pct: 99,
        window_secs: 30,
        pre_infection_generation: 42,
        sample_keys: vec!["ledger.csv.locked".into()],
        detected_at_ms: 1_700_000_000_000,
        overwrite_ops: 20,
        delete_ops: 0,
        extension_mutated_ops: 20,
        ransom_note_detected: false,
    };
    let evt: CloudEvent = payload.to_cloud_event("evt-rw-ctrl-1", "gamja-gw-s3/node-1")?;
    assert_eq!(evt.event_type, RANSOMWARE_SUSPECTED_EVENT_TYPE);
    assert_eq!(evt.severity, EventSeverity::Critical);
    node.consensus()
        .propose(ControllerCommand::RecordOutboxEvent {
            event: evt,
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap()
        .into_result()?;

    // 4. Seal an active immutable WORM lock + an already-expired WORM lock.
    let seal_active = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/seal".into(),
        body: serde_json::to_vec(&SealWormRequest {
            lock_id: Some("worm-active-42".into()),
            scope: "bucket:finance".into(),
            snapshot_id: "pre-infection-gen-42".into(),
            branch_id: None,
            base_generation: 42,
            retain_secs: 86_400,
            sealed_at_ms: None,
            retain_until_ms: None,
            principal_id: "user:mallory".into(),
            reason: "ransomware suspected".into(),
            sealed_by: Some("native-decision-engine".into()),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(seal_active.status, 200);
    let active_lock: WormLockRecord = serde_json::from_slice(&seal_active.body).unwrap();
    assert_eq!(active_lock.lock_id, "worm-active-42");

    // Duplicate WORM lock ID fails closed (409 Conflict).
    let dup_seal = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/seal".into(),
        body: serde_json::to_vec(&SealWormRequest {
            lock_id: Some("worm-active-42".into()),
            scope: "bucket:finance".into(),
            snapshot_id: "pre-infection-gen-42".into(),
            branch_id: None,
            base_generation: 42,
            retain_secs: 86_400,
            sealed_at_ms: None,
            retain_until_ms: None,
            principal_id: "user:mallory".into(),
            reason: "duplicate".into(),
            sealed_by: None,
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(dup_seal.status, 409);

    // Deleting active WORM lock before retain_until_ms MUST fail closed with 403.
    let early_del = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/delete".into(),
        body: serde_json::to_vec(&DeleteWormRequest {
            lock_id: "worm-active-42".into(),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(early_del.status, 403);

    // Expired lock (retain_until_ms in the past) can be deleted cleanly.
    let seal_expired = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/seal".into(),
        body: serde_json::to_vec(&SealWormRequest {
            lock_id: Some("worm-expired-1".into()),
            scope: "bucket:scratch".into(),
            snapshot_id: "snap-old".into(),
            branch_id: None,
            base_generation: 10,
            retain_secs: 10,
            sealed_at_ms: Some(1_000),
            retain_until_ms: Some(2_000),
            principal_id: "user:eve".into(),
            reason: "old lock".into(),
            sealed_by: None,
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(seal_expired.status, 200);

    // 5. Quarantine principal + restore WORM lock.
    let quar_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/quarantine".into(),
        body: serde_json::to_vec(&QuarantineRequest {
            principal_id: "user:mallory".into(),
            reason: "high entropy overwrite burst".into(),
            incident_id: Some("inc-001".into()),
            worm_lock_id: Some("worm-active-42".into()),
            quarantined_by: Some("native-decision-engine".into()),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(quar_resp.status, 200);
    let q_rec: QuarantinedPrincipal = serde_json::from_slice(&quar_resp.body).unwrap();
    assert_eq!(q_rec.principal_id, "user:mallory");

    let restore_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/restore".into(),
        body: serde_json::to_vec(&RestoreWormRequest {
            lock_id: "worm-active-42".into(),
            target_scope: Some("bucket:finance".into()),
            target_generation: Some(42),
            reason: Some("approved lossless rollback".into()),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(restore_resp.status, 200);
    let restored: RestoreWormReply = serde_json::from_slice(&restore_resp.body).unwrap();
    assert!(restored.restored);
    assert_eq!(restored.lock.lock_id, "worm-active-42");

    // 6. Restart controller and verify OPS_STATE snapshot/reopen reload preserves all shield state.
    drop(handler);
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;
    let restarted_handler = api::build_handler(node.consensus().clone());

    let svc = ControllerShieldService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let status = svc.status()?;
    assert_eq!(status.policy, updated_policy);
    assert_eq!(status.suspected_alerts_total, 1);
    assert_eq!(status.active_worm_locks.len(), 2);
    assert_eq!(status.quarantined_principals.len(), 1);
    assert_eq!(
        status.quarantined_principals[0].principal_id,
        "user:mallory"
    );

    // Active lock still fails closed after reopen; expired lock deletes cleanly.
    let early_del_after = rt.block_on(restarted_handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/delete".into(),
        body: serde_json::to_vec(&DeleteWormRequest {
            lock_id: "worm-active-42".into(),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(early_del_after.status, 403);

    let expired_del = rt.block_on(restarted_handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/worm/delete".into(),
        body: serde_json::to_vec(&DeleteWormRequest {
            lock_id: "worm-expired-1".into(),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(expired_del.status, 200);

    // Unquarantine principal.
    let unquar = rt.block_on(restarted_handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/unquarantine".into(),
        body: serde_json::to_vec(&UnquarantineRequest {
            principal_id: "user:mallory".into(),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(unquar.status, 200);
    let unquar_reply: UnquarantineReply = serde_json::from_slice(&unquar.body).unwrap();
    assert!(unquar_reply.unquarantined);

    let final_status_resp = rt.block_on(restarted_handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/shield/status".into(),
        body: Vec::new(),
        peer: Some(admin_peer),
        fingerprint: None,
    }));
    assert_eq!(final_status_resp.status, 200);
    let final_status: ShieldStatusReply = serde_json::from_slice(&final_status_resp.body).unwrap();
    assert_eq!(final_status.active_worm_locks.len(), 1);
    assert!(final_status.quarantined_principals.is_empty());
    assert_eq!(final_status.suspected_alerts_total, 1);

    drop(svc);
    drop(restarted_handler);
    node.shutdown()?;
    Ok(())
}
