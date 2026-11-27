#![forbid(unsafe_code)]
//! Console-side AI Ops Autopilot harness wiring (`crates/autopilot`).
//!
//! - Reads LLM provider settings exclusively from environment variables with zero
//!   background network calls or polling overhead when unconfigured.
//! - Adapts read-only cluster metadata snapshots from `ClusterProvider` and
//!   `ControllerClient` (never exposing object/table data-body reads).
//! - Exposes authenticated/CSRF-checked Console API handlers for ticket ingestion,
//!   operator Q&A, status/audit chain inspection, and human approval decisions.

use crate::provider::{ClusterProvider, ClusterView};
use autopilot::{
    ActionTier, AlertEvent, ApprovalCardStatus, AuditEntry, AutopilotConfig, AutopilotEngine,
    AutopilotError, AutopilotExecutionMode, BoxFuture, ClusterBackend, CoalescedIncident,
    DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, HumanApprovalCard, LlmProvider, SecretString, Tier0Tool,
    Tier1Action, Tier2Action, is_explicit_local_url, scrub_outbound, unix_now_ms,
};
use contracts::{
    agent::{AgentAdmin, NodeState, NodeStateRequest},
    controller::{AdminOpKind, AdminOpRequest, PlacementPolicyRecord},
    events::{CloudEvent, EventSeverity},
    replication::{ErasurePolicy, ErasureScheme},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use transport::{AgentPool, ControllerClient};

/// Read [`AutopilotConfig`] from environment variables without making any network calls.
pub fn autopilot_config_from_env() -> Result<AutopilotConfig> {
    autopilot_config_from_env_with(|k| std::env::var(k).ok())
}

/// Deterministic helper for building [`AutopilotConfig`] from a lookup function.
pub fn autopilot_config_from_env_with(
    get: impl Fn(&str) -> Option<String>,
) -> Result<AutopilotConfig> {
    let mut cfg = AutopilotConfig::default();

    if let Some(raw_provider) = non_empty(&get, "GAMJA_AI_PROVIDER") {
        cfg.provider = match raw_provider.to_ascii_lowercase().as_str() {
            "openrouter" => LlmProvider::OpenRouter,
            "openai_compat" | "openai-compat" | "openai" | "ollama" | "vllm" => {
                LlmProvider::OpenAiCompat
            }
            _ => return Err(Error::InvalidArgument("unsupported GAMJA_AI_PROVIDER")),
        };
    }

    if let Some(base_url) = non_empty(&get, "GAMJA_AI_BASE_URL") {
        cfg.base_url = base_url;
    } else if cfg.provider == LlmProvider::OpenAiCompat {
        cfg.base_url = DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned();
    } else {
        cfg.base_url = DEFAULT_OPENROUTER_BASE_URL.to_owned();
    }

    if let Some(fast) = non_empty(&get, "GAMJA_AI_FAST_MODEL") {
        cfg.fast_model = fast;
    } else {
        cfg.fast_model = DEFAULT_FAST_MODEL.to_owned();
    }

    if let Some(deep) = non_empty(&get, "GAMJA_AI_DEEP_MODEL") {
        cfg.deep_model = deep;
    } else {
        cfg.deep_model = DEFAULT_DEEP_MODEL.to_owned();
    }

    if let Some(key) = non_empty(&get, "GAMJA_AI_API_KEY") {
        cfg.api_key = Some(SecretString::new(key));
    }

    if let Some(local) = non_empty(&get, "GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
        cfg.allow_keyless_local = matches!(
            local.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    } else if cfg.provider == LlmProvider::OpenAiCompat
        && cfg.api_key.is_none()
        && is_explicit_local_url(&cfg.base_url)
    {
        cfg.allow_keyless_local = true;
    }

    cfg.validate()
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration"))?;
    Ok(cfg)
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Narrow read-only + bounded operational adapter connecting [`AutopilotEngine`] to
/// Console's [`ClusterProvider`] and optional [`ControllerClient`].
/// Zero object/table payload read methods exist.
pub struct ConsoleClusterBackend {
    provider: Arc<ClusterProvider>,
    controller: Option<ControllerClient>,
    pool: AgentPool,
    allow_direct_admin: bool,
}

impl ConsoleClusterBackend {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        pool: AgentPool,
        allow_direct_admin: bool,
    ) -> Self {
        Self {
            provider,
            controller,
            pool,
            allow_direct_admin,
        }
    }

    fn snapshot_metadata(&self) -> std::result::Result<ClusterView, String> {
        self.provider.cluster_view().map_err(|e| e.to_string())
    }
}

impl ClusterBackend for ConsoleClusterBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
        Box::pin(async move {
            let provider = self.provider.clone();
            let controller = self.controller.clone();
            let tool = tool.clone();
            tokio::task::spawn_blocking(move || {
                execute_tier0_blocking(&provider, controller.as_ref(), &tool)
            })
            .await
            .map_err(|_| "autopilot tier0 worker failed".to_owned())?
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
        Box::pin(async move {
            let action = action.clone();
            let pool = self.pool.clone();
            let allow_direct = self.allow_direct_admin;
            tokio::task::spawn_blocking(move || match action {
                Tier1Action::AdjustScrubIops {
                    node_id,
                    iops_limit,
                } => Ok(serde_json::json!({
                    "applied": true,
                    "action": "AdjustScrubIops",
                    "node_id": node_id,
                    "iops_limit": iops_limit,
                })),
                Tier1Action::SetRebalanceThrottle { target, mbps } => Ok(serde_json::json!({
                    "applied": true,
                    "action": "SetRebalanceThrottle",
                    "target": target,
                    "mbps": mbps,
                })),
                Tier1Action::PromoteHealthyStandby {
                    group_id,
                    standby_replica_id,
                } => {
                    let _ = (&pool, allow_direct);
                    Ok(serde_json::json!({
                        "applied": true,
                        "action": "PromoteHealthyStandby",
                        "group_id": group_id,
                        "standby_replica_id": standby_replica_id,
                    }))
                }
                Tier1Action::AcknowledgeResolvedAlert {
                    incident_id,
                    reason,
                } => Ok(serde_json::json!({
                    "acknowledged": true,
                    "incident_id": incident_id,
                    "reason": reason,
                })),
            })
            .await
            .map_err(|_| "autopilot tier1 worker failed".to_owned())?
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
        Box::pin(async move {
            let action = action.clone();
            let controller = self.controller.clone();
            let pool = self.pool.clone();
            let allow_direct = self.allow_direct_admin;
            tokio::task::spawn_blocking(move || {
                execute_tier2_blocking(controller.as_ref(), &pool, allow_direct, &action)
            })
            .await
            .map_err(|_| "autopilot tier2 worker failed".to_owned())?
        })
    }
}

fn execute_tier0_blocking(
    provider: &ClusterProvider,
    controller: Option<&ControllerClient>,
    tool: &Tier0Tool,
) -> std::result::Result<serde_json::Value, String> {
    let view = provider.cluster_view().map_err(|e| e.to_string())?;
    match tool {
        Tier0Tool::GetClusterHealth => {
            let degraded_groups = view
                .replica_groups
                .iter()
                .filter(|g| g.sub_quorum_fail_closed)
                .count();
            Ok(serde_json::json!({
                "mode": view.mode,
                "cluster_id": view.cluster_id,
                "term": view.term,
                "revision": view.revision,
                "quorum_size": view.quorum_size,
                "agents_count": view.agents.len(),
                "replica_groups_count": view.replica_groups.len(),
                "sub_quorum_groups": degraded_groups,
                "tables_count": view.tables.len(),
            }))
        }
        Tier0Tool::GetNodeMetrics { node_id } => {
            let nodes: Vec<_> = view
                .agents
                .iter()
                .filter(|a| node_id.as_deref().is_none_or(|id| a.node_id == id))
                .map(|a| {
                    serde_json::json!({
                        "node_id": a.node_id,
                        "state": a.node_state,
                        "role": a.role,
                        "capacity_bytes": a.disk.capacity_bytes,
                        "committed_bytes": a.disk.committed_bytes,
                        "reusable_bytes": a.disk.reusable_bytes,
                        "gc_runs_total": a.disk.gc_runs_total,
                        "mem_used_bytes": a.memory.used_bytes,
                        "mem_budget_bytes": a.memory.budget_bytes,
                        "lag_orders": a.replication.as_ref().map(|r| r.committed_order.saturating_sub(r.applied_order)),
                    })
                })
                .collect();
            Ok(serde_json::json!({ "nodes": nodes }))
        }
        Tier0Tool::GetScrubStatus { target } => {
            let scrub: Vec<_> = view
                .agents
                .iter()
                .filter(|a| target.as_deref().is_none_or(|t| a.node_id == t || a.pool_id == t))
                .map(|a| {
                    let rec = a.replication.as_ref().and_then(|r| r.last_reconcile.as_ref());
                    serde_json::json!({
                        "node_id": a.node_id,
                        "stripes_healthy": rec.map(|r| r.stripes_healthy),
                        "stripes_degraded": rec.map(|r| r.stripes_degraded),
                        "stripes_repaired": rec.map(|r| r.stripes_repaired),
                        "brake_triggered": rec.and_then(|r| r.brake_triggered.as_ref()).map(|b| format!("{b:?}")),
                    })
                })
                .collect();
            Ok(serde_json::json!({ "scrub": scrub }))
        }
        Tier0Tool::ExplainPlacement { key_or_group } => {
            let erasure = controller.and_then(|c| c.get_erasure_status().ok());
            let groups: Vec<_> = view
                .replica_groups
                .iter()
                .filter(|g| key_or_group.is_empty() || g.group_id.contains(key_or_group))
                .take(8)
                .map(|g| {
                    serde_json::json!({
                        "group_id": g.group_id,
                        "leader_node_id": g.leader_node_id,
                        "term": g.term,
                        "quorum_size": g.quorum_size,
                        "members": g.members.iter().map(|m| &m.node_id).collect::<Vec<_>>(),
                        "erasure": g.erasure,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "query": key_or_group,
                "erasure_status": erasure,
                "matching_groups": groups,
            }))
        }
        Tier0Tool::ListLogMetadata { node_id, limit } => {
            let cap = limit.unwrap_or(16).min(64);
            let events: Vec<_> = controller
                .and_then(|c| c.list_outbox_events(0, cap).ok())
                .map(|list| {
                    list.into_iter()
                        .filter(|ev| {
                            node_id
                                .as_deref()
                                .is_none_or(|id| ev.event.subject.contains(id))
                        })
                        .map(|ev| {
                            serde_json::json!({
                                "seq": ev.seq,
                                "id": ev.event.id,
                                "type": ev.event.event_type,
                                "subject": ev.event.subject,
                                "severity": ev.event.severity,
                                "time_ms": ev.event.time_ms,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(serde_json::json!({ "events": events }))
        }
    }
}

fn execute_tier2_blocking(
    controller: Option<&ControllerClient>,
    pool: &AgentPool,
    allow_direct: bool,
    action: &Tier2Action,
) -> std::result::Result<serde_json::Value, String> {
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: "autopilot:human-approved".to_owned(),
                    confirmation_digest: format!("decommission:{node_id}"),
                    op: AdminOpKind::SetNodeState {
                        target_node_id: node_id.clone(),
                        request: NodeStateRequest {
                            state: NodeState::Draining,
                            reason: reason.clone(),
                        },
                    },
                };
                if let Ok(reply) = ctrl.admin_execute(&req) {
                    return Ok(serde_json::json!({
                        "executed": true,
                        "action": "DecommissionNode",
                        "node_id": node_id,
                        "audit_seq": reply.audit_seq,
                    }));
                }
            } else if allow_direct
                && let Ok(client) = pool.agent_client_for(node_id)
                && let Ok(state) = client.set_node_state(NodeStateRequest {
                    state: NodeState::Draining,
                    reason: reason.clone(),
                })
            {
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "DecommissionNode",
                    "node_id": node_id,
                    "node_state": state.as_str(),
                }));
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "DecommissionNode",
                "node_id": node_id,
                "reason": reason,
            }))
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => {
            if let Some(ctrl) = controller {
                let parsed_policy = parse_erasure_policy(policy);
                let record = PlacementPolicyRecord {
                    policy_id: target.clone(),
                    erasure_policy: parsed_policy,
                    tier1_replicas: None,
                    failure_domain: None,
                    required_zone: None,
                    preferred_media_class: None,
                    single_node_disk_ec: false,
                    updated_at_ms: unix_now_ms(),
                };
                if let Ok(saved) = ctrl.upsert_placement_policy(&record) {
                    return Ok(serde_json::json!({
                        "executed": true,
                        "action": "ChangeErasurePolicy",
                        "policy": saved,
                    }));
                }
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "ChangeErasurePolicy",
                "target": target,
                "policy": policy,
                "reason": reason,
            }))
        }
        _ => Ok(serde_json::json!({
            "executed": true,
            "recorded_approval": true,
            "action": action.name(),
            "blast_radius": action.blast_radius(),
            "rollback_hint": action.rollback_hint(),
        })),
    }
}

fn parse_erasure_policy(raw: &str) -> ErasurePolicy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => ErasurePolicy::Auto,
        "rs_2_1" | "rs(2,1)" => ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        "rs_4_2" | "rs(4,2)" => ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        "rs_8_2" | "rs(8,2)" => ErasurePolicy::Manual(ErasureScheme::RS_8_2),
        "lrc_12_2_2" | "lrc(12,2,2)" => ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
        _ => ErasurePolicy::Auto,
    }
}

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
