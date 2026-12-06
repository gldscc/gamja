//! Thread-safe standalone 2-plane Autopilot runtime service.

use crate::{
    ask_confirm::{
        AskResponse, CONVERSATIONAL_CONFIRM_WINDOW_MS, build_suggested_prompts,
        collect_referenced_prescriptions, execute_conversational_directive,
        parse_conversational_directive,
    },
    backend::ControllerBackend,
    read_snapshot::AutopilotReadSnapshot,
};
use arc_swap::ArcSwap;
use autopilot::{
    AlertEvent, ApprovalCardStatus, AuditLog, AutopilotConfig, AutopilotDurabilityPort,
    AutopilotEngine, FileAutopilotStore, HumanApprovalCard, OperatorAnswer, PreparedAsk,
    PreparedDecide, PreparedTicket, TicketOutcome, Tier2ApprovalMode, now_ms, scrub_outbound,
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

/// Thread-safe standalone Autopilot service coordinating `AutopilotEngine`, wait-free read
/// snapshots (`ArcSwap`), and metrics without holding the engine lock across external LLM I/O.
pub struct AutopilotService {
    backend: Arc<ControllerBackend>,
    engine: Mutex<AutopilotEngine>,
    read_snapshot: ArcSwap<AutopilotReadSnapshot>,
    card_windows: parking_lot::Mutex<HashMap<String, Instant>>,
    metrics: Arc<AutopilotMetrics>,
}

impl AutopilotService {
    pub fn new(config: AutopilotConfig, backend: Arc<ControllerBackend>) -> Result<Self> {
        Self::new_with_store(config, backend, None)
    }

    pub fn new_with_store(
        config: AutopilotConfig,
        backend: Arc<ControllerBackend>,
        store: Option<Arc<FileAutopilotStore>>,
    ) -> Result<Self> {
        let llm_enabled = config.is_llm_enabled();
        let engine = match store {
            Some(s) => AutopilotEngine::with_durability(
                config,
                backend.clone(),
                s as Arc<dyn AutopilotDurabilityPort>,
            ),
            None => AutopilotEngine::new(config, backend.clone()),
        }
        .map_err(Error::backend)?;
        let initial_snapshot = Arc::new(AutopilotReadSnapshot::from_engine(&engine));
        Ok(Self {
            backend,
            engine: Mutex::new(engine),
            read_snapshot: ArcSwap::new(initial_snapshot),
            card_windows: parking_lot::Mutex::new(HashMap::new()),
            metrics: AutopilotMetrics::new(llm_enabled),
        })
    }

    pub(crate) async fn reload_state_snapshot(&self) -> Result<()> {
        let mut engine = self.engine.lock().await;
        engine.reload_from_durability().map_err(Error::backend)?;
        self.record_card_windows(&engine);
        self.sync_after_card_decision(&engine);
        Ok(())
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
        let mut windows = self.card_windows.lock();
        let now = Instant::now();
        let now_ms = now_ms();
        let window_ms = u128::from(CONVERSATIONAL_CONFIRM_WINDOW_MS);
        for card in engine.pending_cards() {
            if now_ms.saturating_sub(card.created_at_ms) <= CONVERSATIONAL_CONFIRM_WINDOW_MS {
                windows.entry(card.card_id.clone()).or_insert(now);
            }
        }
        windows.retain(|card_id, issued_at| {
            now.saturating_duration_since(*issued_at).as_millis() <= window_ms
                && engine
                    .approval_cards()
                    .iter()
                    .any(|c| c.card_id == *card_id && c.status == ApprovalCardStatus::Pending)
        });
    }

    pub(crate) fn remove_card_window(&self, card_id: &str) {
        self.card_windows.lock().remove(card_id);
    }

    pub(crate) fn is_card_window_valid(&self, card: &HumanApprovalCard, now_ms: u64) -> bool {
        if let Some(issued_at) = self.card_windows.lock().get(&card.card_id) {
            return issued_at.elapsed().as_millis() <= u128::from(CONVERSATIONAL_CONFIRM_WINDOW_MS);
        }
        now_ms.saturating_sub(card.created_at_ms) <= CONVERSATIONAL_CONFIRM_WINDOW_MS
    }

    /// Shifts a pending card's conversational confirmation window into the past for tests.
    #[doc(hidden)]
    pub fn backdate_card_window_for_test(&self, card_id: &str, age: std::time::Duration) {
        if let Some(ts) = Instant::now().checked_sub(age) {
            self.card_windows.lock().insert(card_id.to_owned(), ts);
        }
    }

    pub(crate) fn set_backend_human_actor(&self, actor: &str) {
        self.backend.set_active_actor(AuditLog::human_actor(actor));
    }

    pub(crate) fn sync_backend_decision_ai_actor(&self, engine: &AutopilotEngine) {
        self.backend.set_active_actor(decision_ai_actor(engine));
    }

    pub(crate) fn actor_restore_guard(&self, engine: &AutopilotEngine) -> ActorRestoreGuard<'_> {
        ActorRestoreGuard {
            backend: &self.backend,
            restore_actor: decision_ai_actor(engine),
        }
    }

    pub async fn set_mode(&self, req: SetModeRequest) -> Result<SetModeReply> {
        let mode = Tier2ApprovalMode::parse(&req.mode).ok_or(Error::InvalidArgument(
            "invalid tier2_approval_mode; expected auto_approve, advisory, or manual_only".into(),
        ))?;
        let mut engine = self.engine.lock().await;
        engine.set_tier2_approval_mode(mode);
        self.sync_backend_decision_ai_actor(&engine);
        self.sync_after_card_decision(&engine);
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
                "autopilot ticket requires non-empty subject and event_type".into(),
            ));
        }

        // Sync live controller `in_flight_maintenance` markers without holding the engine mutex across RPCs.
        let snapshot_guard = self
            .sync_maintenance_for(&alert.cluster, alert.timestamp_ms)
            .await?;

        // Phase 1 (Short Lock): register maintenance markers, run Plane 1 evaluation, publish
        // snapshot so newly queued pending cards are immediately visible, then release lock.
        let pending_review = {
            let mut engine = self.engine.lock().await;
            self.sync_backend_decision_ai_actor(&engine);
            for marker in snapshot_guard.in_flight_markers() {
                engine
                    .maintenance_guard_mut()
                    .register_marker(marker.clone());
            }

            match engine.prepare_ticket(alert).await? {
                PreparedTicket::Done(outcome) => {
                    return Ok(self.finish_ticket_response(&engine, *outcome));
                }
                PreparedTicket::NeedsTier2Review(pending) => {
                    self.record_card_windows(&engine);
                    self.sync_after_card_decision(&engine);
                    pending
                }
            }
        };

        // Phase 2 (Unlocked Async I/O): await Tier-2 Decision AI LLM review completely lock-free.
        let completed = (*pending_review).execute_review().await;

        // Phase 3 (Short Lock): re-validate mode/card/circuit-breaker, commit & publish snapshot.
        let mut engine = self.engine.lock().await;
        self.sync_backend_decision_ai_actor(&engine);
        let outcome = engine.commit_ticket(completed).await;
        Ok(self.finish_ticket_response(&engine, outcome))
    }

    fn finish_ticket_response(
        &self,
        engine: &AutopilotEngine,
        outcome: TicketOutcome,
    ) -> serde_json::Value {
        self.metrics.tickets_total.fetch_add(1, Ordering::Relaxed);
        if matches!(outcome, TicketOutcome::CoalescedDuplicate { .. }) {
            self.metrics
                .incidents_coalesced_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.record_card_windows(engine);
        let chain_valid = self.sync_after_card_decision(engine);
        let pending_count = engine.pending_cards().len();
        let prescriptions_count = engine.prescriptions().len();

        serde_json::json!({
            "configured": true,
            "native_decision_enabled": true,
            "llm_enabled": engine.is_llm_enabled(),
            "tier2_approval_mode": engine.tier2_approval_mode(),
            "circuit_breaker": engine.circuit_breaker_status(),
            "outcome": outcome,
            "pending_count": pending_count,
            "prescriptions_count": prescriptions_count,
            "chain_valid": chain_valid,
        })
    }

    /// Run Plane 1 on-demand native decision evaluation (`POST /v1/autopilot/decide`).
    pub async fn decide(&self, req: DecideRequest) -> Result<serde_json::Value> {
        let alert = self.build_decide_alert(req).await?;
        let snapshot_guard = self
            .sync_maintenance_for(&alert.cluster, alert.timestamp_ms)
            .await?;

        // Phase 1 (Short Lock): evaluate Plane 1 rules, publish pending snapshot, release lock.
        let pending_review = {
            let mut engine = self.engine.lock().await;
            self.sync_backend_decision_ai_actor(&engine);
            for marker in snapshot_guard.in_flight_markers() {
                engine
                    .maintenance_guard_mut()
                    .register_marker(marker.clone());
            }

            match engine.prepare_decide(alert).await? {
                PreparedDecide::Done(eval) => {
                    return self.finish_decide_response(&engine, *eval);
                }
                PreparedDecide::NeedsTier2Review(pending) => {
                    self.record_card_windows(&engine);
                    self.sync_after_card_decision(&engine);
                    pending
                }
            }
        };

        // Phase 2 (Unlocked Async I/O): await Tier-2 Decision AI LLM review completely lock-free.
        let completed = (*pending_review).execute_review().await;

        // Phase 3 (Short Lock): re-validate mode/card/circuit-breaker, commit & publish snapshot.
        let mut engine = self.engine.lock().await;
        self.sync_backend_decision_ai_actor(&engine);
        let eval = engine.commit_decide(completed).await;
        self.finish_decide_response(&engine, eval)
    }

    fn finish_decide_response(
        &self,
        engine: &AutopilotEngine,
        eval: autopilot::DecisionEvalResult,
    ) -> Result<serde_json::Value> {
        self.record_card_windows(engine);
        self.sync_after_card_decision(engine);
        let mut out = serde_json::to_value(eval).map_err(Error::backend)?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "tier2_approval_mode".to_owned(),
                serde_json::to_value(engine.tier2_approval_mode()).map_err(Error::backend)?,
            );
            obj.insert(
                "circuit_breaker".to_owned(),
                serde_json::to_value(engine.circuit_breaker_status()).map_err(Error::backend)?,
            );
        }
        Ok(out)
    }

    async fn build_decide_alert(&self, req: DecideRequest) -> Result<AlertEvent> {
        if let Some(payload) = req.alert {
            let alert = payload.into_alert();
            if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
                return Err(Error::InvalidArgument(
                    "autopilot decide alert requires non-empty subject and event_type".into(),
                ));
            }
            return Ok(alert);
        }

        let backend = self.backend.clone();
        let (live_cluster, live_details) =
            tokio::task::spawn_blocking(move || backend.live_decision_snapshot())
                .await
                .map_err(|_| Error::ResourceExhausted("snapshot worker failed".into()))?;

        let ts = req.timestamp_ms.unwrap_or_else(now_ms);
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

    /// Wait-free O(1) read from the latest published `ArcSwap<AutopilotReadSnapshot>`.
    pub async fn prescriptions(&self) -> Result<PrescriptionsReply> {
        Ok(self.read_snapshot.load().prescriptions_reply())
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
                "autopilot question must be 1..=8192 bytes".into(),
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

        // Phase 1 (Short Lock): scrub inputs & grounded native context, prepare LLM plan, release lock.
        let plan = {
            let mut engine = self.engine.lock().await;
            self.metrics.ask_total.fetch_add(1, Ordering::Relaxed);
            match engine.prepare_ask(question, &context, now_ms()) {
                PreparedAsk::Immediate(ans) => {
                    return self.finish_ask_response(&engine, question, ans);
                }
                PreparedAsk::Execute(plan) => plan,
            }
        };

        // Phase 2 (Unlocked Async I/O): run chat_completion & read-only tools completely lock-free.
        let completed = plan.execute().await?;

        // Phase 3 (Short Lock): commit audit entries/cards, update card_windows, publish snapshot.
        let mut engine = self.engine.lock().await;
        let ans = engine.commit_ask(completed);
        self.finish_ask_response(&engine, question, ans)
    }

    fn finish_ask_response(
        &self,
        engine: &AutopilotEngine,
        question: &str,
        ans: OperatorAnswer,
    ) -> Result<serde_json::Value> {
        self.record_card_windows(engine);
        let audit_seq = self.publish_snapshot_and_metrics(engine).audit_head_seq();
        let llm_enabled = engine.is_llm_enabled();
        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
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
        serde_json::to_value(resp).map_err(Error::backend)
    }

    fn publish_snapshot_and_metrics(&self, engine: &AutopilotEngine) -> Arc<AutopilotReadSnapshot> {
        let snapshot = Arc::new(AutopilotReadSnapshot::from_engine(engine));
        self.read_snapshot.store(Arc::clone(&snapshot));
        self.metrics
            .approvals_pending
            .store(snapshot.pending_count() as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(snapshot.chain_valid(), Ordering::Release);
        snapshot
    }

    pub(crate) fn sync_after_card_decision(&self, engine: &AutopilotEngine) -> bool {
        self.publish_snapshot_and_metrics(engine).chain_valid()
    }

    /// Wait-free O(1) read from the latest published `ArcSwap<AutopilotReadSnapshot>`.
    pub async fn status(&self) -> Result<AutopilotStatusReply> {
        Ok(self.read_snapshot.load().status_reply())
    }

    pub async fn approve_card(&self, card_id: &str, actor: &str) -> Result<serde_json::Value> {
        let mut engine = self.engine.lock().await;
        // Restore the decision-AI backend actor even if approval fails or is cancelled mid-await.
        let _restore_actor = self.actor_restore_guard(&engine);
        self.set_backend_human_actor(actor);
        let exec = match engine.approve_card(card_id, actor, now_ms()).await {
            Ok(exec) => exec,
            Err(err) => {
                if !engine.pending_cards().iter().any(|c| c.card_id == card_id) {
                    self.remove_card_window(card_id);
                }
                self.sync_after_card_decision(&engine);
                return Err(err.into());
            }
        };
        self.remove_card_window(card_id);
        let chain_valid = self.sync_after_card_decision(&engine);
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
        let card = engine.reject_card(card_id, actor, reason, now_ms())?;
        self.remove_card_window(card_id);
        let chain_valid = self.sync_after_card_decision(&engine);
        Ok(serde_json::json!({
            "card": card,
            "chain_valid": chain_valid,
        }))
    }
}

fn decision_ai_actor(engine: &AutopilotEngine) -> String {
    if engine.tier2_approval_mode() == Tier2ApprovalMode::AutoApprove && engine.is_llm_enabled() {
        let cfg = engine.config();
        AuditLog::decision_ai_actor(cfg.provider, &cfg.deep_model)
    } else {
        "decision-ai:native".to_owned()
    }
}

pub(crate) struct ActorRestoreGuard<'a> {
    backend: &'a ControllerBackend,
    restore_actor: String,
}

impl Drop for ActorRestoreGuard<'_> {
    fn drop(&mut self) {
        self.backend.set_active_actor(self.restore_actor.as_str());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn alert(s: &str) -> AlertEvent {
        AlertEvent {
            event_id: format!("evt-{s}"),
            cluster: "c".into(),
            zone: "z".into(),
            subject: s.into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: now_ms(),
            summary: s.into(),
            details: serde_json::json!({"offline_nodes":1}),
        }
    }

    #[tokio::test]
    async fn card_windows_prune_expired_and_remove_decided_cards() {
        let svc = AutopilotService::new(
            AutopilotConfig::default(),
            Arc::new(ControllerBackend::new(None)),
        )
        .unwrap();
        for n in ["node-01", "node-02", "node-03"] {
            svc.ingest_alert(alert(n)).await.unwrap();
        }
        let ids: Vec<String> = svc
            .engine_lock()
            .await
            .pending_cards()
            .iter()
            .map(|c| c.card_id.clone())
            .collect();
        assert_eq!((ids.len(), svc.card_windows.lock().len()), (3, 3));

        // Approving without a configured controller fails closed and keeps the card window pending.
        let approve_err = svc.approve_card(&ids[0], "alice").await.unwrap_err();
        assert!(
            approve_err
                .to_string()
                .contains("controller endpoint not configured"),
            "unexpected approve_card error: {approve_err}"
        );
        assert!(svc.card_windows.lock().contains_key(&ids[0]));

        svc.reject_card(&ids[0], "alice", "no-ctrl").await.unwrap();
        assert!(!svc.card_windows.lock().contains_key(&ids[0]));
        svc.reject_card(&ids[1], "bob", "fp").await.unwrap();
        assert_eq!(svc.card_windows.lock().len(), 1);

        svc.backdate_card_window_for_test(&ids[2], Duration::from_secs(65));
        svc.backdate_card_window_for_test("stale-orphan", Duration::from_secs(65));
        svc.ingest_alert(alert("node-04")).await.unwrap();
        let c4 = svc
            .engine_lock()
            .await
            .pending_cards()
            .last()
            .unwrap()
            .card_id
            .clone();
        {
            let w = svc.card_windows.lock();
            assert!(
                !w.contains_key(&ids[2])
                    && !w.contains_key("stale-orphan")
                    && w.contains_key(&c4)
                    && w.len() == 1
            );
        }
        svc.reject_card(&c4, "bob", "cleanup").await.unwrap();
        assert!(svc.card_windows.lock().is_empty());
    }

    #[tokio::test]
    async fn approve_card_restores_decision_ai_actor_on_error() {
        let backend = Arc::new(ControllerBackend::new(None));
        let svc = AutopilotService::new(AutopilotConfig::default(), backend.clone()).unwrap();
        let err = svc.approve_card("missing-card", "alice").await.unwrap_err();
        assert!(matches!(err, Error::NotFound));
        assert_eq!(backend.active_actor(), "decision-ai:native");
    }
}
