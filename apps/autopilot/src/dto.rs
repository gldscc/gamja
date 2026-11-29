//! Request/response DTOs, metrics, and alert normalization for standalone `gamja-autopilot`.

use autopilot::{
    AlertEvent, AuditEntry, CircuitBreakerStatus, CoalescedIncident, DecisionPrescription,
    HumanApprovalCard, LlmProvider, Tier2ApprovalMode, unix_now_ms,
};
use contracts::events::{CloudEvent, EventSeverity};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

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

        let _ = writeln!(
            out,
            "# HELP gamja_node_ready Whether gamja-autopilot is ready to serve requests (1=ready, 0=not ready)."
        );
        let _ = writeln!(out, "# TYPE gamja_node_ready gauge");
        let _ = writeln!(out, "gamja_node_ready {ready}");
        self.append_autopilot_series(&mut out);
        out
    }

    fn append_autopilot_series(&self, out: &mut String) {
        let llm_enabled = u8::from(self.llm_enabled.load(Ordering::Acquire));
        let tickets = self.tickets_total.load(Ordering::Relaxed);
        let coalesced = self.incidents_coalesced_total.load(Ordering::Relaxed);
        let pending = self.approvals_pending.load(Ordering::Relaxed);
        let asks = self.ask_total.load(Ordering::Relaxed);
        let sub_events = self.subscriber_events_total.load(Ordering::Relaxed);
        let chain_valid = u8::from(self.audit_chain_valid.load(Ordering::Acquire));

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
    }
}

impl transport::MetricsSource for AutopilotMetrics {
    fn snapshot(&self) -> transport::MetricsSnapshot {
        transport::MetricsSnapshot {
            ready: self.is_ready(),
            ..Default::default()
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        let mut out = String::with_capacity(1024);
        self.append_autopilot_series(&mut out);
        Some(out)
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

/// Optional payload accepted by `POST /v1/autopilot/decide` for on-demand Plane 1 evaluation.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct DecideRequest {
    #[serde(default)]
    pub alert: Option<TicketIngestPayload>,
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub severity: Option<EventSeverity>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub timestamp_ms: Option<u64>,
    #[serde(default)]
    pub details: Option<serde_json::Value>,
}

/// Response returned by `GET /v1/autopilot/prescriptions`.
#[derive(Clone, Debug, Serialize)]
pub struct PrescriptionsReply {
    pub prescriptions: Vec<DecisionPrescription>,
    pub total: usize,
}

/// Request body for `POST /v1/autopilot/mode` switching Decision AI Tier-2 governance mode.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetModeRequest {
    pub mode: String,
}

/// Response returned by `POST /v1/autopilot/mode`.
#[derive(Clone, Debug, Serialize)]
pub struct SetModeReply {
    pub tier2_approval_mode: Tier2ApprovalMode,
    pub circuit_breaker: CircuitBreakerStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct AutopilotStatusReply {
    pub configured: bool,
    pub enabled: bool,
    pub native_decision_enabled: bool,
    pub llm_enabled: bool,
    pub mode: &'static str,
    pub tier2_approval_mode: Tier2ApprovalMode,
    pub circuit_breaker: CircuitBreakerStatus,
    pub provider: LlmProvider,
    pub fast_model: String,
    pub deep_model: String,
    pub coalesce_window_secs: u64,
    pub incidents: Vec<CoalescedIncident>,
    pub cards: Vec<HumanApprovalCard>,
    pub prescriptions: Vec<DecisionPrescription>,
    pub prescriptions_count: usize,
    pub pending_count: usize,
    pub audit_entries: Vec<AuditEntry>,
    pub audit_head_hash: String,
    pub chain_valid: bool,
}
