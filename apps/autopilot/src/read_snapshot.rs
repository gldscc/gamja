//! Wait-free `ArcSwap` read snapshot for `/v1/autopilot/status` and `/v1/autopilot/prescriptions`.

use crate::dto::{AutopilotStatusReply, PrescriptionsReply};
use autopilot::{
    ApprovalCardStatus, AuditEntry, AutopilotEngine, CoalescedIncident, DecisionPrescription,
    HourlyCircuitBreaker, now_ms,
};
use std::sync::Arc;

/// Maximum number of most-recent audit entries included in `/v1/autopilot/status` snapshots.
pub const MAX_STATUS_AUDIT_ENTRIES: usize = 64;

/// Immutable point-in-time read projection of [`AutopilotEngine`] published via `ArcSwap`
/// after every short state mutation.
///
/// Serves `/status` and `/prescriptions` in wait-free O(1) without acquiring the engine mutex,
/// even while external LLM HTTP requests are in flight.
#[derive(Clone, Debug)]
pub(crate) struct AutopilotReadSnapshot {
    status: AutopilotStatusReply,
    circuit_breaker: HourlyCircuitBreaker,
    audit_head_seq: Option<u64>,
}

impl AutopilotReadSnapshot {
    pub(crate) fn from_engine(engine: &AutopilotEngine) -> Self {
        let cfg = engine.config();
        let llm_enabled = engine.is_llm_enabled();
        let mut incidents: Vec<CoalescedIncident> = engine
            .coalescer()
            .active_incidents()
            .into_iter()
            .cloned()
            .collect();
        incidents.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        let cards = engine.approval_cards().to_vec();
        let pending_count = cards
            .iter()
            .filter(|c| c.status == ApprovalCardStatus::Pending)
            .count();
        let prescriptions: Vec<DecisionPrescription> =
            engine.prescriptions().iter().rev().cloned().collect();
        let prescriptions_count = prescriptions.len();
        let audit = engine.audit_log();
        let audit_summary = audit.summary();
        let audit_entries: Arc<[AuditEntry]> = audit.recent_tail(MAX_STATUS_AUDIT_ENTRIES).into();
        let audit_head_seq = audit_summary.head_seq;
        let audit_head_hash = audit_summary.head_hash.clone();
        let chain_valid = audit_summary.verified;
        let circuit_breaker = engine.circuit_breaker().clone();

        let status = AutopilotStatusReply {
            configured: true,
            enabled: true,
            native_decision_enabled: true,
            llm_enabled,
            mode: if llm_enabled {
                "assisted"
            } else {
                "native_only"
            },
            tier2_approval_mode: engine.tier2_approval_mode(),
            circuit_breaker: circuit_breaker.status(now_ms()),
            provider: cfg.provider,
            fast_model: cfg.fast_model.clone(),
            deep_model: cfg.deep_model.clone(),
            coalesce_window_secs: cfg.coalesce_window_secs,
            incidents,
            cards,
            prescriptions,
            prescriptions_count,
            pending_count,
            audit_entries,
            audit_summary,
            audit_head_hash,
            chain_valid,
        };

        Self {
            status,
            circuit_breaker,
            audit_head_seq,
        }
    }

    pub(crate) fn status_reply(&self) -> AutopilotStatusReply {
        let mut reply = self.status.clone();
        reply.circuit_breaker = self.circuit_breaker.status(now_ms());
        reply
    }

    pub(crate) fn prescriptions_reply(&self) -> PrescriptionsReply {
        PrescriptionsReply {
            prescriptions: self.status.prescriptions.clone(),
            total: self.status.prescriptions_count,
        }
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.status.pending_count
    }

    pub(crate) fn chain_valid(&self) -> bool {
        self.status.chain_valid
    }

    pub(crate) fn audit_head_seq(&self) -> Option<u64> {
        self.audit_head_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autopilot::{
        AlertEvent, AutopilotConfig, BoxFuture, ClusterBackend, DEFAULT_MAX_AUDIT_ENTRIES,
        ExecutionContext, Tier0Tool, Tier1Action, Tier2Action,
    };
    use contracts::events::EventSeverity;

    struct NoopBackend;
    impl ClusterBackend for NoopBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
    }

    #[tokio::test]
    async fn snapshot_publishes_bounded_arc_tail_and_o1_summary_across_eviction() {
        let mut engine =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        assert_eq!(engine.audit_log().max_entries(), DEFAULT_MAX_AUDIT_ENTRIES);
        engine.set_audit_max_entries(128);

        for i in 1..=200u64 {
            let _ = engine
                .decide_now(AlertEvent {
                    event_id: format!("ev-snap-{i}"),
                    cluster: "prod".into(),
                    zone: "az-a".into(),
                    subject: format!("node-{i:03}"),
                    event_type: "io.gamja.cluster.node_degraded".into(),
                    severity: EventSeverity::Critical,
                    timestamp_ms: 1_700_000_000_000 + i * 10,
                    summary: "node degraded".into(),
                    details: serde_json::json!({ "offline_nodes": 1 }),
                })
                .await
                .unwrap();
        }

        let snap = AutopilotReadSnapshot::from_engine(&engine);
        let reply1 = snap.status_reply();
        let reply2 = snap.status_reply();

        // Zero-copy Arc sharing across status replies and strict tail bound.
        assert!(Arc::ptr_eq(&reply1.audit_entries, &reply2.audit_entries));
        assert_eq!(reply1.audit_entries.len(), MAX_STATUS_AUDIT_ENTRIES);
        assert_eq!(reply1.audit_summary.retained_entries, 128);
        assert!(reply1.audit_summary.evicted_count >= 72);
        assert_eq!(
            reply1.audit_summary.total_entries,
            reply1.audit_summary.evicted_count + reply1.audit_summary.retained_entries as u64
        );
        assert!(reply1.audit_summary.verified);
        assert!(reply1.chain_valid);
        assert_eq!(reply1.audit_head_hash, reply1.audit_summary.head_hash);
        assert_eq!(
            reply1.audit_entries.last().map(|e| e.seq),
            reply1.audit_summary.head_seq
        );
    }
}
