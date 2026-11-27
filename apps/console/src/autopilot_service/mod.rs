#![forbid(unsafe_code)]
//! Console-side AI Ops Autopilot harness wiring (`crates/autopilot`).
//!
//! - Reads LLM provider settings exclusively from environment variables with zero
//!   background network calls or polling overhead when unconfigured.
//! - Adapts read-only cluster metadata snapshots from `ClusterProvider` and
//!   `ControllerClient` (never exposing object/table data-body reads).
//! - Exposes authenticated/CSRF-checked Console API handlers for ticket ingestion,
//!   operator Q&A, status/audit chain inspection, and human approval decisions.

pub mod backend;
pub mod env;

pub use backend::ConsoleClusterBackend;
pub use env::{autopilot_config_from_env, autopilot_config_from_env_with};

use crate::provider::ClusterProvider;
use autopilot::{
    ActionTier, AlertEvent, ApprovalCardStatus, AuditEntry, AutopilotConfig, AutopilotEngine,
    AutopilotError, AutopilotExecutionMode, CoalescedIncident, HumanApprovalCard, LlmProvider,
    scrub_outbound, unix_now_ms,
};
use contracts::events::{CloudEvent, EventSeverity};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use transport::{AgentPool, ControllerClient};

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
    fn into_alert(self) -> AlertEvent {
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

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRequest {
    pub question: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectRequest {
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

/// Thread-safe Console Autopilot runtime service.
pub struct AutopilotService {
    backend: Arc<ConsoleClusterBackend>,
    engine: Mutex<AutopilotEngine>,
}

impl AutopilotService {
    pub fn from_env(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        pool: AgentPool,
        allow_direct_admin: bool,
    ) -> Result<Self> {
        let cfg = autopilot_config_from_env()?;
        Self::with_config(cfg, provider, controller, pool, allow_direct_admin)
    }

    pub fn with_config(
        config: AutopilotConfig,
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        pool: AgentPool,
        allow_direct_admin: bool,
    ) -> Result<Self> {
        let backend = Arc::new(ConsoleClusterBackend::new(
            provider,
            controller,
            pool,
            allow_direct_admin,
        ));
        let engine = AutopilotEngine::new(config, backend.clone())
            .map_err(|e| Error::Backend(Box::new(e)))?;
        Ok(Self {
            backend,
            engine: Mutex::new(engine),
        })
    }

    pub async fn ingest_ticket(&self, payload: TicketIngestPayload) -> Result<serde_json::Value> {
        let alert = payload.into_alert();
        if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "autopilot ticket requires non-empty subject and event_type",
            ));
        }
        let mut engine = self.engine.lock().await;
        let outcome = engine
            .handle_ticket(alert)
            .await
            .map_err(map_autopilot_err)?;
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        let pending_count = engine.pending_cards().len();
        Ok(serde_json::json!({
            "configured": engine.is_llm_enabled(),
            "outcome": outcome,
            "pending_count": pending_count,
            "chain_valid": chain_valid,
        }))
    }

    pub async fn ask(&self, req: AskRequest) -> Result<serde_json::Value> {
        let question = req.question.trim();
        if question.is_empty() || question.len() > 8192 {
            return Err(Error::InvalidArgument(
                "autopilot question must be 1..=8192 bytes",
            ));
        }
        let context = match req.context {
            Some(c) if !c.trim().is_empty() => scrub_outbound(&c).sanitized,
            _ => match self.backend.snapshot_metadata() {
                Ok(view) => {
                    let meta = serde_json::json!({
                        "mode": view.mode,
                        "cluster_id": view.cluster_id,
                        "term": view.term,
                        "revision": view.revision,
                        "agents": view.agents.len(),
                        "replica_groups": view.replica_groups.len(),
                    });
                    scrub_outbound(&meta.to_string()).sanitized
                }
                Err(_) => "cluster metadata unavailable".to_owned(),
            },
        };

        let mut engine = self.engine.lock().await;
        if !engine.is_llm_enabled() {
            let q_scrub = scrub_outbound(question).report;
            return Ok(serde_json::json!({
                "configured": false,
                "mode": "disabled",
                "answer": "Autopilot is unconfigured (zero background overhead). Set GAMJA_AI_API_KEY to enable AI Ops Q&A.",
                "model_used": null,
                "escalated_to_deep": false,
                "steps_taken": 0,
                "step_cap_reached": false,
                "blocked_cards": [],
                "rejected_forbidden_tools": [],
                "scrub_report": q_scrub,
            }));
        }

        let ans = engine
            .ask_operator(question, &context, unix_now_ms())
            .await
            .map_err(map_autopilot_err)?;
        Ok(serde_json::json!({
            "configured": true,
            "mode": "enabled",
            "model_used": ans.model_used,
            "escalated_to_deep": ans.escalated_to_deep,
            "steps_taken": ans.steps_taken,
            "step_cap_reached": ans.step_cap_reached,
            "answer": ans.answer,
            "rejected_forbidden_tools": ans.rejected_forbidden_tools,
            "blocked_cards": ans.blocked_cards,
            "scrub_report": ans.scrub_report,
        }))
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
        let chain_valid = engine.audit_log().verify_chain().is_ok();
        Ok(serde_json::json!({
            "card": card,
            "chain_valid": chain_valid,
        }))
    }
}

fn map_autopilot_err(err: AutopilotError) -> Error {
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

/// Helper to keep unused import clean across builds.
pub(crate) fn _tier_label(t: ActionTier) -> &'static str {
    t.as_str()
}
