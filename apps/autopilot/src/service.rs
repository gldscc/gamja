//! Thread-safe Autopilot runtime service and lock-free OpenMetrics counters.

use crate::{
    ask_confirm::{
        AskResponse, CONVERSATIONAL_CONFIRM_WINDOW_MS, build_suggested_prompts,
        execute_conversational_directive, parse_conversational_directive,
    },
    backend::AutopilotControllerBackend,
};
use autopilot::{
    AlertEvent, ApprovalCardStatus, AuditEntry, AutopilotConfig, AutopilotEngine, AutopilotError,
    AutopilotExecutionMode, CoalescedIncident, HumanApprovalCard, LlmProvider, TicketOutcome,
    scrub_outbound, unix_now_ms,
};
use contracts::events::{CloudEvent, EventSeverity};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::Mutex;

/// Lock-free OpenMetrics counters and gauges exposed on `:9090/metrics`.
#[derive(Debug)]
pub struct AutopilotMetrics {
    pub ready: AtomicBool,
    pub llm_enabled: AtomicBool,
    pub tickets_total: AtomicU64,
    pub incidents_coalesced_total: AtomicU64,
    pub approvals_pending: AtomicU64,
    pub ask_total: AtomicU64,
    pub subscriber_events_total: AtomicU64,
    pub audit_chain_valid: AtomicBool,
}

impl AutopilotMetrics {
    pub fn new(llm_enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            llm_enabled: AtomicBool::new(llm_enabled),
            tickets_total: AtomicU64::new(0),
            incidents_coalesced_total: AtomicU64::new(0),
            approvals_pending: AtomicU64::new(0),
            ask_total: AtomicU64::new(0),
            subscriber_events_total: AtomicU64::new(0),
            audit_chain_valid: AtomicBool::new(true),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Render OpenMetrics / Prometheus 0.0.4 exposition text.
    pub fn render_openmetrics(&self) -> String {
        let mut out = String::with_capacity(1024);
        let ready = u8::from(self.is_ready());
        let llm_enabled = u8::from(self.llm_enabled.load(Ordering::Acquire));
        let tickets = self.tickets_total.load(Ordering::Relaxed);
        let coalesced = self.incidents_coalesced_total.load(Ordering::Relaxed);
        let pending = self.approvals_pending.load(Ordering::Relaxed);
        let asks = self.ask_total.load(Ordering::Relaxed);
        let sub_events = self.subscriber_events_total.load(Ordering::Relaxed);
        let chain_valid = u8::from(self.audit_chain_valid.load(Ordering::Acquire));

        let _ = writeln!(
            out,
            "# HELP gamja_node_ready Whether gamja-autopilot is ready to serve requests (1=ready, 0=not ready)."
        );
        let _ = writeln!(out, "# TYPE gamja_node_ready gauge");
        let _ = writeln!(out, "gamja_node_ready {ready}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_llm_enabled Whether outbound LLM reasoning is configured (1=enabled, 0=disabled)."
        );
        let _ = writeln!(out, "# TYPE gamja_autopilot_llm_enabled gauge");
        let _ = writeln!(out, "gamja_autopilot_llm_enabled {llm_enabled}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_tickets_total Total operational alert tickets processed."
        );
        let _ = writeln!(out, "# TYPE gamja_autopilot_tickets_total counter");
        let _ = writeln!(out, "gamja_autopilot_tickets_total {tickets}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_incidents_coalesced_total Total duplicate alert tickets coalesced within the dedup window."
        );
        let _ = writeln!(
            out,
            "# TYPE gamja_autopilot_incidents_coalesced_total counter"
        );
        let _ = writeln!(out, "gamja_autopilot_incidents_coalesced_total {coalesced}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_approvals_pending Current number of pending Tier-2 human approval cards."
        );
        let _ = writeln!(out, "# TYPE gamja_autopilot_approvals_pending gauge");
        let _ = writeln!(out, "gamja_autopilot_approvals_pending {pending}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_ask_total Total operator Q&A queries handled."
        );
        let _ = writeln!(out, "# TYPE gamja_autopilot_ask_total counter");
        let _ = writeln!(out, "gamja_autopilot_ask_total {asks}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_subscriber_events_total Total Event Bus outbox events observed by the headless subscriber."
        );
        let _ = writeln!(
            out,
            "# TYPE gamja_autopilot_subscriber_events_total counter"
        );
        let _ = writeln!(out, "gamja_autopilot_subscriber_events_total {sub_events}");

        let _ = writeln!(
            out,
            "# HELP gamja_autopilot_audit_chain_valid Whether the BLAKE3 audit hash chain verifies cleanly (1=valid, 0=corrupt)."
        );
        let _ = writeln!(out, "# TYPE gamja_autopilot_audit_chain_valid gauge");
        let _ = writeln!(out, "gamja_autopilot_audit_chain_valid {chain_valid}");
        out
    }
}

/// Supported ticket ingestion payloads on `POST /v1/autopilot/tickets`.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum TicketIngestPayload {
    Alert(AlertEvent),
    CloudEventWrapper {
        event: CloudEvent,
        #[serde(default = "default_cluster")]
        cluster: String,
        #[serde(default = "default_zone")]
        zone: String,
    },
    CloudEventDirect(CloudEvent),
    Simplified {
        #[serde(default = "default_cluster")]
        cluster: String,
        #[serde(default = "default_zone")]
        zone: String,
        subject: String,
        event_type: String,
        #[serde(default)]
        severity: EventSeverity,
        #[serde(default)]
        timestamp_ms: Option<u64>,
        summary: String,
        #[serde(default)]
        details: serde_json::Value,
    },
}

fn default_cluster() -> String {
    "default".to_owned()
}

fn default_zone() -> String {
    "default".to_owned()
}

impl TicketIngestPayload {
    pub fn into_alert(self) -> AlertEvent {
        match self {
            Self::Alert(mut a) => {
                if a.timestamp_ms == 0 {
                    a.timestamp_ms = unix_now_ms();
                }
                a
            }
            Self::CloudEventWrapper {
                event,
                cluster,
                zone,
            } => AlertEvent::from_cloud_event(&event, cluster, zone),
            Self::CloudEventDirect(event) => alert_from_cloud_event(&event),
            Self::Simplified {
                cluster,
                zone,
                subject,
                event_type,
                severity,
                timestamp_ms,
                summary,
                details,
            } => {
                let ts = timestamp_ms.unwrap_or_else(unix_now_ms);
                AlertEvent {
                    event_id: format!("evt-{ts}"),
                    cluster,
                    zone,
                    subject,
                    event_type,
                    severity,
                    timestamp_ms: ts,
                    summary,
                    details,
                }
            }
        }
    }
}

pub fn alert_from_cloud_event(event: &CloudEvent) -> AlertEvent {
    let cluster = event
        .data
        .get("cluster")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default")
        .to_owned();
    let zone = event
        .data
        .get("zone")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default")
        .to_owned();
    AlertEvent::from_cloud_event(event, cluster, zone)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRequest {
    pub question: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectRequest {
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AutopilotStatusReply {
    pub configured: bool,
    pub mode: AutopilotExecutionMode,
    pub provider: LlmProvider,
    pub fast_model: String,
    pub deep_model: String,
    pub coalesce_window_secs: u64,
    pub incidents: Vec<CoalescedIncident>,
    pub cards: Vec<HumanApprovalCard>,
    pub pending_count: usize,
    pub audit_entries: Vec<AuditEntry>,
    pub audit_head_hash: String,
    pub chain_valid: bool,
}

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
            for card in engine.pending_cards() {
                windows.entry(card.card_id.clone()).or_insert(now);
            }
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

    pub async fn ingest_ticket(&self, payload: TicketIngestPayload) -> Result<serde_json::Value> {
        self.ingest_alert(payload.into_alert()).await
    }

    pub async fn ingest_alert(&self, alert: AlertEvent) -> Result<serde_json::Value> {
        if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "autopilot ticket requires non-empty subject and event_type",
            ));
        }

        // Sync live controller `in_flight_maintenance` markers without holding the engine mutex across RPCs.
        let snapshot_guard = {
            let backend = self.backend.clone();
            let cluster = alert.cluster.clone();
            let ts = alert.timestamp_ms;
            tokio::task::spawn_blocking(move || {
                let mut g = autopilot::MaintenanceConflictGuard::new();
                backend.sync_maintenance_markers(&mut g, &cluster, ts);
                g
            })
            .await
            .map_err(|_| Error::ResourceExhausted("maintenance sync worker failed".into()))?
        };

        let mut engine = self.engine.lock().await;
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
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        let pending_count = engine.pending_cards().len();
        self.record_card_windows(&engine);
        self.metrics
            .approvals_pending
            .store(pending_count as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(chain_valid, Ordering::Release);

        Ok(serde_json::json!({
            "configured": engine.is_llm_enabled(),
            "outcome": outcome,
            "pending_count": pending_count,
            "chain_valid": chain_valid,
        }))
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

        if !engine.is_llm_enabled() {
            let q_scrub = scrub_outbound(question).report;
            let pending = engine.pending_cards();
            let resp = AskResponse {
                configured: false,
                mode: "disabled",
                answer: "Autopilot is unconfigured (zero background overhead). Set GAMJA_AI_API_KEY to enable AI Ops Q&A.".to_owned(),
                model_used: None,
                escalated_to_deep: false,
                steps_taken: 0,
                step_cap_reached: false,
                blocked_cards: Vec::new(),
                rejected_forbidden_tools: Vec::new(),
                scrub_report: q_scrub,
                suggested_prompts: build_suggested_prompts(&pending, false),
                audit_seq: None,
                decision_status: None,
                card: None,
                execution_result: None,
            };
            return serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)));
        }

        let ans = engine
            .ask_operator(question, &context, unix_now_ms())
            .await
            .map_err(map_autopilot_err)?;
        self.record_card_windows(&engine);
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        self.metrics
            .audit_chain_valid
            .store(chain_valid, Ordering::Release);
        let pending = engine.pending_cards();
        let audit_seq = engine.audit_log().entries().last().map(|e| e.seq);
        let resp = AskResponse {
            configured: true,
            mode: "enabled",
            answer: ans.answer,
            model_used: Some(ans.model_used),
            escalated_to_deep: ans.escalated_to_deep,
            steps_taken: ans.steps_taken,
            step_cap_reached: ans.step_cap_reached,
            blocked_cards: ans.blocked_cards,
            rejected_forbidden_tools: ans.rejected_forbidden_tools,
            scrub_report: ans.scrub_report,
            suggested_prompts: build_suggested_prompts(&pending, true),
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
        let audit_entries = engine.audit_log().entries().to_vec();
        let audit_head_hash = engine.audit_log().head_hash().to_owned();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        Ok(AutopilotStatusReply {
            configured: engine.is_llm_enabled(),
            mode: cfg.execution_mode(),
            provider: cfg.provider,
            fast_model: cfg.fast_model.clone(),
            deep_model: cfg.deep_model.clone(),
            coalesce_window_secs: cfg.coalesce_window_secs,
            incidents,
            cards,
            pending_count,
            audit_entries,
            audit_head_hash,
            chain_valid,
        })
    }

    pub async fn approve_card(&self, card_id: &str, actor: &str) -> Result<serde_json::Value> {
        let mut engine = self.engine.lock().await;
        let exec = engine
            .approve_card(card_id, actor, unix_now_ms())
            .await
            .map_err(map_autopilot_err)?;
        let pending_count = engine.pending_cards().len();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        self.metrics
            .approvals_pending
            .store(pending_count as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(chain_valid, Ordering::Release);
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
        let pending_count = engine.pending_cards().len();
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        self.metrics
            .approvals_pending
            .store(pending_count as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(chain_valid, Ordering::Release);
        Ok(serde_json::json!({
            "card": card,
            "chain_valid": chain_valid,
        }))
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
