//! Thread-safe standalone 2-plane Autopilot runtime service.

use crate::{
    ask_confirm::{
        AskResponse, CONVERSATIONAL_CONFIRM_WINDOW_MS, build_suggested_prompts,
        collect_referenced_prescriptions, execute_conversational_directive,
        parse_conversational_directive,
    },
    backend::AutopilotControllerBackend,
};
use autopilot::{
    AlertEvent, ApprovalCardStatus, AuditLog, AutopilotConfig, AutopilotEngine, AutopilotError,
    CoalescedIncident, DecisionPrescription, HumanApprovalCard, TicketOutcome, Tier2ApprovalMode,
    scrub_outbound, unix_now_ms,
};
use contracts::events::EventSeverity;
use model::{Error, Result};
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use tokio::sync::Mutex;

pub use crate::dto::{
    ApproveRequest, AskRequest, AutopilotMetrics, AutopilotStatusReply, DecideRequest,
    PrescriptionsReply, RejectRequest, SetModeReply, SetModeRequest, TicketIngestPayload,
    alert_from_cloud_event,
};

/// Thread-safe standalone Autopilot service coordinating `AutopilotEngine` and metrics.
pub struct AutopilotService {
    backend: Arc<AutopilotControllerBackend>,
    engine: Mutex<AutopilotEngine>,
    card_windows: std::sync::Mutex<HashMap<String, Instant>>,
    metrics: Arc<AutopilotMetrics>,
}

impl AutopilotService {
    pub fn new(config: AutopilotConfig, backend: Arc<AutopilotControllerBackend>) -> Result<Self> {
        let llm_enabled = config.is_llm_enabled();
        let engine = AutopilotEngine::new(config, backend.clone())
            .map_err(|e| Error::Backend(Box::new(e)))?;
        Ok(Self {
            backend,
            engine: Mutex::new(engine),
            card_windows: std::sync::Mutex::new(HashMap::new()),
            metrics: AutopilotMetrics::new(llm_enabled),
        })
    }

    pub fn metrics(&self) -> &Arc<AutopilotMetrics> {
        &self.metrics
    }

    pub(crate) async fn engine_lock(&self) -> tokio::sync::MutexGuard<'_, AutopilotEngine> {
        self.engine.lock().await
    }

    pub(crate) fn record_ask_metric(&self) {
        self.metrics.ask_total.fetch_add(1, Ordering::Relaxed);
    }

    fn record_card_windows(&self, engine: &AutopilotEngine) {
        if let Ok(mut windows) = self.card_windows.lock() {
            let now = Instant::now();
            let now_ms = unix_now_ms();
            let window_ms = u128::from(CONVERSATIONAL_CONFIRM_WINDOW_MS);
            for card in engine.pending_cards() {
                if now_ms.saturating_sub(card.created_at_ms) <= CONVERSATIONAL_CONFIRM_WINDOW_MS {
                    windows.entry(card.card_id.clone()).or_insert(now);
                }
            }
            windows.retain(|_, issued_at| {
                now.saturating_duration_since(*issued_at).as_millis() <= window_ms
            });
        }
    }

    fn remove_card_window(&self, card_id: &str) {
        if let Ok(mut windows) = self.card_windows.lock() {
            windows.remove(card_id);
        }
    }

    pub(crate) fn is_card_window_valid(&self, card: &HumanApprovalCard, now_ms: u64) -> bool {
        if let Ok(windows) = self.card_windows.lock()
            && let Some(issued_at) = windows.get(&card.card_id)
        {
            return issued_at.elapsed().as_millis() <= u128::from(CONVERSATIONAL_CONFIRM_WINDOW_MS);
        }
        now_ms.saturating_sub(card.created_at_ms) <= CONVERSATIONAL_CONFIRM_WINDOW_MS
    }

    /// Shifts a pending card's conversational confirmation window into the past for tests.
    #[doc(hidden)]
    pub fn backdate_card_window_for_test(&self, card_id: &str, age: std::time::Duration) {
        if let Ok(mut windows) = self.card_windows.lock()
            && let Some(ts) = Instant::now().checked_sub(age)
        {
            windows.insert(card_id.to_owned(), ts);
        }
    }

    pub(crate) fn set_backend_human_actor(&self, actor: &str) {
        self.backend.set_active_actor(AuditLog::human_actor(actor));
    }

    pub(crate) fn sync_backend_decision_ai_actor(&self, engine: &AutopilotEngine) {
        if engine.tier2_approval_mode() == Tier2ApprovalMode::AutoApprove && engine.is_llm_enabled()
        {
            let cfg = engine.config();
            self.backend
                .set_active_actor(AuditLog::decision_ai_actor(cfg.provider, &cfg.deep_model));
        } else {
            self.backend.set_active_actor("decision-ai:native");
        }
    }

    pub async fn set_mode(&self, req: SetModeRequest) -> Result<SetModeReply> {
        let mode = Tier2ApprovalMode::parse(&req.mode).ok_or(Error::InvalidArgument(
            "invalid tier2_approval_mode; expected auto_approve, advisory, or manual_only",
        ))?;
        let mut engine = self.engine.lock().await;
        engine.set_tier2_approval_mode(mode);
        self.sync_backend_decision_ai_actor(&engine);
        Ok(SetModeReply {
            tier2_approval_mode: engine.tier2_approval_mode(),
            circuit_breaker: engine.circuit_breaker_status(),
        })
    }

    pub async fn ingest_ticket(&self, payload: TicketIngestPayload) -> Result<serde_json::Value> {
        self.ingest_alert(payload.into_alert()).await
    }

    async fn sync_maintenance_for(
        &self,
        cluster: &str,
        ts_ms: u64,
    ) -> Result<autopilot::MaintenanceConflictGuard> {
        let backend = self.backend.clone();
        let cluster = cluster.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut g = autopilot::MaintenanceConflictGuard::new();
            backend.sync_maintenance_markers(&mut g, &cluster, ts_ms);
            g
        })
        .await
        .map_err(|_| Error::ResourceExhausted("maintenance sync worker failed".into()))
    }

    pub async fn ingest_alert(&self, alert: AlertEvent) -> Result<serde_json::Value> {
        if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "autopilot ticket requires non-empty subject and event_type",
            ));
        }

        // Sync live controller `in_flight_maintenance` markers without holding the engine mutex across RPCs.
        let snapshot_guard = self
            .sync_maintenance_for(&alert.cluster, alert.timestamp_ms)
            .await?;

        let mut engine = self.engine.lock().await;
        self.sync_backend_decision_ai_actor(&engine);
        for marker in snapshot_guard.in_flight_markers() {
            engine
                .maintenance_guard_mut()
                .register_marker(marker.clone());
        }

        let outcome = engine
            .handle_ticket(alert)
            .await
            .map_err(map_autopilot_err)?;

        self.metrics.tickets_total.fetch_add(1, Ordering::Relaxed);
        if matches!(outcome, TicketOutcome::CoalescedDuplicate { .. }) {
            self.metrics
                .incidents_coalesced_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.record_card_windows(&engine);
        self.sync_after_card_decision(&engine);
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        let pending_count = engine.pending_cards().len();
        let prescriptions_count = engine.prescriptions().len();

        Ok(serde_json::json!({
            "configured": true,
            "native_decision_enabled": true,
            "llm_enabled": engine.is_llm_enabled(),
            "tier2_approval_mode": engine.tier2_approval_mode(),
            "circuit_breaker": engine.circuit_breaker_status(),
            "outcome": outcome,
            "pending_count": pending_count,
            "prescriptions_count": prescriptions_count,
            "chain_valid": chain_valid,
        }))
    }

    /// Run Plane 1 on-demand native decision evaluation (`POST /v1/autopilot/decide`).
    pub async fn decide(&self, req: DecideRequest) -> Result<serde_json::Value> {
        let alert = self.build_decide_alert(req).await?;
        let snapshot_guard = self
            .sync_maintenance_for(&alert.cluster, alert.timestamp_ms)
            .await?;

        let mut engine = self.engine.lock().await;
        self.sync_backend_decision_ai_actor(&engine);
        for marker in snapshot_guard.in_flight_markers() {
            engine
                .maintenance_guard_mut()
                .register_marker(marker.clone());
        }

        let eval = engine.decide_now(alert).await.map_err(map_autopilot_err)?;
        self.record_card_windows(&engine);
        self.sync_after_card_decision(&engine);
        let mut out = serde_json::to_value(eval).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "tier2_approval_mode".to_owned(),
                serde_json::to_value(engine.tier2_approval_mode())
                    .map_err(|e| Error::Backend(Box::new(e)))?,
            );
            obj.insert(
                "circuit_breaker".to_owned(),
                serde_json::to_value(engine.circuit_breaker_status())
                    .map_err(|e| Error::Backend(Box::new(e)))?,
            );
        }
        Ok(out)
    }

    async fn build_decide_alert(&self, req: DecideRequest) -> Result<AlertEvent> {
        if let Some(payload) = req.alert {
            let alert = payload.into_alert();
            if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
                return Err(Error::InvalidArgument(
                    "autopilot decide alert requires non-empty subject and event_type",
                ));
            }
            return Ok(alert);
        }

        let backend = self.backend.clone();
        let (live_cluster, live_details) =
            tokio::task::spawn_blocking(move || backend.live_decision_snapshot())
                .await
                .map_err(|_| Error::ResourceExhausted("snapshot worker failed".into()))?;

        let ts = req.timestamp_ms.unwrap_or_else(unix_now_ms);
        let has_custom_signal = req.kind.is_some()
            || req.event_type.is_some()
            || req.summary.is_some()
            || req.details.is_some();
        let cluster = req
            .cluster
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or(live_cluster);
        let zone = req
            .zone
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let subject = req
            .subject
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cluster.clone());
        let event_type = req
            .kind
            .or(req.event_type)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "io.gamja.cluster.on_demand_check".to_owned());
        let severity = req.severity.unwrap_or(if has_custom_signal {
            EventSeverity::Warning
        } else {
            EventSeverity::Info
        });
        let summary = req
            .summary
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "On-demand native decision evaluation".to_owned());
        let details = merge_details(live_details, req.details);

        Ok(AlertEvent {
            event_id: format!("decide-{ts}"),
            cluster,
            zone,
            subject,
            event_type,
            severity,
            timestamp_ms: ts,
            summary,
            details,
        })
    }

    pub async fn prescriptions(&self) -> Result<PrescriptionsReply> {
        let engine = self.engine.lock().await;
        let prescriptions: Vec<DecisionPrescription> =
            engine.prescriptions().iter().rev().cloned().collect();
        let total = prescriptions.len();
        Ok(PrescriptionsReply {
            prescriptions,
            total,
        })
    }

    pub async fn ask(&self, req: AskRequest) -> Result<serde_json::Value> {
        self.ask_with_actor(req, None).await
    }

    pub async fn ask_with_actor(
        &self,
        req: AskRequest,
        actor: Option<&str>,
    ) -> Result<serde_json::Value> {
        let question = req.question.trim();
        if question.is_empty() || question.len() > 8192 {
            return Err(Error::InvalidArgument(
                "autopilot question must be 1..=8192 bytes",
            ));
        }

        if let Some(directive) = parse_conversational_directive(question) {
            return execute_conversational_directive(self, directive, actor).await;
        }

        let context = match req.context {
            Some(c) if !c.trim().is_empty() => scrub_outbound(&c).sanitized,
            _ => {
                let backend = self.backend.clone();
                let meta = tokio::task::spawn_blocking(move || backend.snapshot_metadata())
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("metadata snapshot worker failed".into())
                    })?;
                match meta {
                    Ok(val) => scrub_outbound(&val.to_string()).sanitized,
                    Err(_) => "cluster metadata unavailable".to_owned(),
                }
            }
        };

        let mut engine = self.engine.lock().await;
        self.metrics.ask_total.fetch_add(1, Ordering::Relaxed);
        let llm_enabled = engine.is_llm_enabled();

        let ans = engine
            .ask_operator(question, &context, unix_now_ms())
            .await
            .map_err(map_autopilot_err)?;
        self.record_card_windows(&engine);
        self.sync_after_card_decision(&engine);

        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
        let audit_seq = engine.audit_log().entries().last().map(|e| e.seq);
        let prescriptions_referenced =
            collect_referenced_prescriptions(rx_list, question, &ans.answer);
        let suggested_prompts = build_suggested_prompts(&pending, rx_list, llm_enabled);
        let mode = if llm_enabled {
            "assisted"
        } else {
            "native_only"
        };

        let resp = AskResponse {
            configured: true,
            native_decision_enabled: true,
            llm_enabled,
            mode,
            answer: ans.answer,
            model_used: Some(ans.model_used),
            escalated_to_deep: ans.escalated_to_deep,
            steps_taken: ans.steps_taken,
            step_cap_reached: ans.step_cap_reached,
            blocked_cards: ans.blocked_cards,
            rejected_forbidden_tools: ans.rejected_forbidden_tools,
            scrub_report: ans.scrub_report,
            suggested_prompts,
            prescriptions_referenced,
            audit_seq,
            decision_status: None,
            card: None,
            execution_result: None,
        };
        serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)))
    }

    pub(crate) fn sync_after_card_decision(&self, engine: &AutopilotEngine) {
        let pending_count = engine.pending_cards().len();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        self.metrics
            .approvals_pending
            .store(pending_count as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(chain_valid, Ordering::Release);
    }

    pub async fn status(&self) -> Result<AutopilotStatusReply> {
        let engine = self.engine.lock().await;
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
        let audit_head_hash = engine.audit_log().head_hash().to_owned();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        Ok(AutopilotStatusReply {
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
            circuit_breaker: engine.circuit_breaker_status(),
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
        })
    }

    pub async fn approve_card(&self, card_id: &str, actor: &str) -> Result<serde_json::Value> {
        let mut engine = self.engine.lock().await;
        self.set_backend_human_actor(actor);
        let exec = engine
            .approve_card(card_id, actor, unix_now_ms())
            .await
            .map_err(map_autopilot_err)?;
        self.remove_card_window(card_id);
        self.sync_backend_decision_ai_actor(&engine);
        self.sync_after_card_decision(&engine);
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        Ok(serde_json::json!({
            "card": exec.card,
            "execution_result": exec.execution_result,
            "chain_valid": chain_valid,
        }))
    }

    pub async fn reject_card(
        &self,
        card_id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<serde_json::Value> {
        let mut engine = self.engine.lock().await;
        let card = engine
            .reject_card(card_id, actor, reason, unix_now_ms())
            .map_err(map_autopilot_err)?;
        self.remove_card_window(card_id);
        self.sync_after_card_decision(&engine);
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        Ok(serde_json::json!({
            "card": card,
            "chain_valid": chain_valid,
        }))
    }
}

fn merge_details(live: serde_json::Value, extra: Option<serde_json::Value>) -> serde_json::Value {
    match (live, extra) {
        (serde_json::Value::Object(mut base), Some(serde_json::Value::Object(ovr))) => {
            for (k, v) in ovr {
                base.insert(k, v);
            }
            serde_json::Value::Object(base)
        }
        (base, None) => base,
        (_, Some(ovr)) => ovr,
    }
}

pub(crate) fn map_autopilot_err(err: AutopilotError) -> Error {
    match err {
        AutopilotError::InvalidConfig(_) => Error::InvalidArgument("invalid autopilot config"),
        AutopilotError::LlmDisabled => {
            Error::InvalidArgument("autopilot LLM execution is disabled")
        }
        AutopilotError::CardNotFound(_) => Error::NotFound,
        AutopilotError::CardAlreadyDecided(_) => {
            Error::Conflict("approval card already decided".into())
        }
        AutopilotError::Provider(msg) | AutopilotError::Backend(msg) => {
            Error::Backend(Box::new(std::io::Error::other(msg)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn degraded_node_alert(subject: &str) -> AlertEvent {
        AlertEvent {
            event_id: format!("evt-{subject}"),
            cluster: "test-cluster".to_owned(),
            zone: "zone-a".to_owned(),
            subject: subject.to_owned(),
            event_type: "io.gamja.cluster.node_degraded".to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: unix_now_ms(),
            summary: format!("Node {subject} degraded"),
            details: serde_json::json!({ "offline_nodes": 1 }),
        }
    }

    #[tokio::test]
    async fn card_windows_prune_expired_and_remove_decided_cards() {
        let backend = Arc::new(AutopilotControllerBackend::new(None));
        let service = AutopilotService::new(AutopilotConfig::default(), backend).unwrap();

        service
            .ingest_alert(degraded_node_alert("node-01"))
            .await
            .unwrap();
        service
            .ingest_alert(degraded_node_alert("node-02"))
            .await
            .unwrap();
        service
            .ingest_alert(degraded_node_alert("node-03"))
            .await
            .unwrap();

        let pending_ids: Vec<String> = {
            let engine = service.engine_lock().await;
            engine
                .pending_cards()
                .iter()
                .map(|c| c.card_id.clone())
                .collect()
        };
        assert_eq!(pending_ids.len(), 3);
        assert_eq!(service.card_windows.lock().unwrap().len(), 3);

        service
            .approve_card(&pending_ids[0], "alice")
            .await
            .unwrap();
        {
            let windows = service.card_windows.lock().unwrap();
            assert!(!windows.contains_key(&pending_ids[0]));
            assert_eq!(windows.len(), 2);
        }

        service
            .reject_card(&pending_ids[1], "bob", "false positive")
            .await
            .unwrap();
        {
            let windows = service.card_windows.lock().unwrap();
            assert!(!windows.contains_key(&pending_ids[1]));
            assert_eq!(windows.len(), 1);
        }

        service.backdate_card_window_for_test(&pending_ids[2], Duration::from_secs(65));
        service.backdate_card_window_for_test("stale-orphan-card", Duration::from_secs(65));
        assert_eq!(service.card_windows.lock().unwrap().len(), 2);

        service
            .ingest_alert(degraded_node_alert("node-04"))
            .await
            .unwrap();
        let card4_id = {
            let engine = service.engine_lock().await;
            engine
                .pending_cards()
                .last()
                .expect("expected pending card for node-04")
                .card_id
                .clone()
        };
        {
            let windows = service.card_windows.lock().unwrap();
            assert!(!windows.contains_key(&pending_ids[2]));
            assert!(!windows.contains_key("stale-orphan-card"));
            assert!(windows.contains_key(&card4_id));
            assert_eq!(windows.len(), 1);
        }

        service
            .reject_card(&card4_id, "bob", "cleanup")
            .await
            .unwrap();
        assert!(service.card_windows.lock().unwrap().is_empty());
    }
}
