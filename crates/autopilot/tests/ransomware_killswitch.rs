use autopilot::{
    AlertEvent, ApprovalCardStatus, AutopilotConfig, AutopilotEngine, BoxFuture, ClusterBackend,
    MaintenanceKind, MaintenanceMarker, PlaybookKind, PrescriptionStatus, TicketOutcome, Tier0Tool,
    Tier1Action, Tier2Action,
};
use contracts::security_shield::{
    RANSOMWARE_SUSPECTED_EVENT_TYPE, RansomwareAlertPayload, WormLockRecord,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct RansomwareTestBackend {
    sealed_locks: Mutex<Vec<WormLockRecord>>,
    quarantined: Mutex<Vec<(String, String, Option<String>)>>,
    restored_locks: Mutex<Vec<String>>,
    tier1_fallback_calls: Mutex<Vec<Tier1Action>>,
}

impl ClusterBackend for RansomwareTestBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            Ok(json!({
                "tool": tool.name(),
                "status": "healthy"
            }))
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            self.tier1_fallback_calls
                .lock()
                .unwrap()
                .push(action.clone());
            Ok(json!({ "ok": true, "action": action.name() }))
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move { Ok(json!({ "ok": true, "action": action.name() })) })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let Tier1Action::SealWormSnapshot {
                scope,
                snapshot_id,
                base_generation,
                retain_secs,
                principal_id,
                reason,
            } = action
            else {
                return Err("expected SealWormSnapshot".to_owned());
            };
            let lock_id = format!("worm-lock-{base_generation}");
            let record = WormLockRecord {
                lock_id: lock_id.clone(),
                scope: scope.clone(),
                snapshot_id: snapshot_id.clone(),
                branch_id: None,
                base_generation: *base_generation,
                retain_until_ms: 2_000_000 + retain_secs * 1000,
                sealed_at_ms: 2_000_000,
                reason: reason.clone(),
                principal_id: principal_id.clone(),
                sealed_by: "native-decision-engine".to_owned(),
            };
            self.sealed_locks.lock().unwrap().push(record);
            Ok(json!({ "sealed": true, "lock_id": lock_id }))
        })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let Tier1Action::QuarantinePrincipal {
                principal_id,
                incident_id,
                worm_lock_id,
                ..
            } = action
            else {
                return Err("expected QuarantinePrincipal".to_owned());
            };
            self.quarantined.lock().unwrap().push((
                principal_id.clone(),
                incident_id.clone(),
                worm_lock_id.clone(),
            ));
            Ok(json!({ "quarantined": true, "principal_id": principal_id }))
        })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let Tier2Action::RestoreWormSnapshot {
                lock_id,
                target_scope,
                target_generation,
                ..
            } = action
            else {
                return Err("expected RestoreWormSnapshot".to_owned());
            };
            self.restored_locks.lock().unwrap().push(lock_id.clone());
            Ok(json!({
                "restored": true,
                "lock_id": lock_id,
                "target_scope": target_scope,
                "target_generation": target_generation
            }))
        })
    }
}

#[tokio::test]
async fn ransomware_suspected_triggers_tier1_worm_quarantine_and_tier2_restore_card() {
    let backend = Arc::new(RansomwareTestBackend::default());
    let mut engine = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();

    // Even if a routine rolling upgrade maintenance window is active, emergency ransomware
    // kill-switch containment must still execute Tier-1 actions and issue the Tier-2 rollback card.
    engine
        .maintenance_guard_mut()
        .register_marker(MaintenanceMarker {
            marker_id: "maint-1".to_owned(),
            kind: MaintenanceKind::RollingUpgrade,
            cluster: "prod".to_owned(),
            zone: None,
            subject: Some("node-01".to_owned()),
            started_at_ms: 1_000_000,
            expires_at_ms: Some(5_000_000),
            reason: "rolling upgrade".to_owned(),
        });

    let payload = RansomwareAlertPayload {
        principal_id: "user:mallory".to_owned(),
        bucket: "finance".to_owned(),
        burst_ops: 32,
        burst_bytes: 2 * 1024 * 1024,
        observed_ratio_pct: 99,
        window_secs: 30,
        pre_infection_generation: 42,
        sample_keys: vec!["ledger.csv.locked".to_owned()],
        detected_at_ms: 2_000_000,
    };
    let cloud_event = payload
        .to_cloud_event("evt-ransom-1", "gamja-pool/node-01")
        .unwrap();
    assert_eq!(cloud_event.event_type, RANSOMWARE_SUSPECTED_EVENT_TYPE);
    let alert = AlertEvent::from_cloud_event(&cloud_event, "prod", "az-a");

    let outcome = engine.handle_ticket(alert).await.unwrap();
    let TicketOutcome::Completed {
        model_used,
        steps_taken,
        executed_tier1,
        blocked_cards,
        evidence,
        prescription,
        ..
    } = outcome
    else {
        panic!("expected Completed ticket outcome");
    };

    assert_eq!(model_used, "native-decision-engine");
    assert_eq!(steps_taken, 0);
    assert_eq!(
        executed_tier1,
        vec!["SealWormSnapshot", "QuarantinePrincipal"]
    );
    assert_eq!(
        evidence.unwrap().playbook,
        PlaybookKind::RansomwareSuspected
    );

    {
        let sealed = backend.sealed_locks.lock().unwrap();
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].lock_id, "worm-lock-42");
        assert_eq!(sealed[0].base_generation, 42);
        assert_eq!(sealed[0].scope, "finance");
        assert_eq!(sealed[0].principal_id, "user:mallory");
    }

    {
        let quarantined = backend.quarantined.lock().unwrap();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].0, "user:mallory");
        assert_eq!(quarantined[0].2.as_deref(), Some("worm-lock-42"));
    }

    assert!(backend.tier1_fallback_calls.lock().unwrap().is_empty());

    assert_eq!(blocked_cards.len(), 1);
    let card = &blocked_cards[0];
    assert_eq!(card.action_name, "RestoreWormSnapshot");
    assert_eq!(card.status, ApprovalCardStatus::Pending);
    assert_eq!(
        card.action,
        Tier2Action::RestoreWormSnapshot {
            lock_id: "worm-lock-42".to_owned(),
            target_scope: "finance".to_owned(),
            target_generation: 42,
            reason: "Approve one-click lossless rollback to sealed pre-infection WORM snapshot"
                .to_owned(),
        }
    );

    let rx = prescription.unwrap();
    assert_eq!(rx.rule_id, "builtin-ransomware-kill-switch");
    assert_eq!(rx.status, PrescriptionStatus::PendingApproval);
    assert_eq!(rx.approval_card_id.as_deref(), Some(card.card_id.as_str()));

    // Admin approves Tier-2 rollback card -> executes restore_worm_snapshot & updates audit/rx.
    let exec = engine
        .approve_card(&card.card_id, "sec-admin", 2_005_000)
        .await
        .unwrap();
    assert_eq!(exec.card.status, ApprovalCardStatus::Approved);
    assert_eq!(
        backend.restored_locks.lock().unwrap().as_slice(),
        &["worm-lock-42".to_owned()]
    );
    assert_eq!(
        engine
            .list_prescriptions()
            .iter()
            .find(|p| p.prescription_id == rx.prescription_id)
            .unwrap()
            .status,
        PrescriptionStatus::Approved
    );
    assert!(engine.audit_log().verify_chain().is_ok());
}
