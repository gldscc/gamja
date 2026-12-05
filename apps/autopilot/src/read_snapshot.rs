//! Wait-free `ArcSwap` read snapshot for `/v1/autopilot/status` and `/v1/autopilot/prescriptions`.

use crate::dto::{AutopilotStatusReply, PrescriptionsReply};
use autopilot::{
    ApprovalCardStatus, AutopilotEngine, CoalescedIncident, DecisionPrescription,
    HourlyCircuitBreaker, now_ms,
};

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
        let audit_entries = engine.audit_log().entries().to_vec();
        let audit_head_seq = audit_entries.last().map(|e| e.seq);
        let audit_head_hash = engine.audit_log().head_hash().to_owned();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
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
