//! Monomorphizable evaluation tracer (`NoTrace` zero-cost hot path & bounded `Recorder`).

use super::policy::{Effect, PolicyKind};
use serde::{Deserialize, Serialize};

/// Maximum number of trace entries retained by [`Recorder`].
pub const MAX_TRACE_ENTRIES: usize = 4_096;

/// Evaluation stage recorded during `evaluate` / `evaluate_trust_policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalStage {
    ExplicitDeny,
    IdentityAllow,
    AuthoringBoundary,
    ResourcePolicy,
    PermissionBoundary,
    SessionPolicy,
    TrustPolicy,
    FinalDecision,
}

/// Outcome recorded for a stage or statement evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Matched,
    NotMatched,
    Blocked,
    Allowed,
    Denied,
}

/// Structured trace entry captured by [`Recorder`] for `/auth/v1/authz/explain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEntry {
    pub stage: EvalStage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_kind: Option<PolicyKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
    pub outcome: StageOutcome,
    pub detail: String,
}

/// Lightweight borrowed event passed to [`Tracer::record_statement`].
#[derive(Clone, Copy, Debug)]
pub struct StatementTraceEvent<'a> {
    pub stage: EvalStage,
    pub doc_id: &'a str,
    pub policy_kind: PolicyKind,
    pub sid: Option<&'a str>,
    pub effect: Effect,
    pub outcome: StageOutcome,
    pub detail: &'a str,
}

/// Zero-overhead policy evaluation trace sink.
pub trait Tracer {
    fn record_statement(&mut self, event: StatementTraceEvent<'_>);
    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, detail: &str);
}

/// Zero-sized no-op tracer used on the production hot path.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTrace;

impl Tracer for NoTrace {
    #[inline(always)]
    fn record_statement(&mut self, _event: StatementTraceEvent<'_>) {}

    #[inline(always)]
    fn record_stage(&mut self, _stage: EvalStage, _outcome: StageOutcome, _detail: &str) {}
}

/// Bounded trace recorder used by `POST /auth/v1/authz/explain` and `gamja authz explain`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recorder {
    pub entries: Vec<TraceEntry>,
    pub truncated: bool,
}

impl Recorder {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, entry: TraceEntry) {
        if self.entries.len() >= MAX_TRACE_ENTRIES {
            self.truncated = true;
            return;
        }
        self.entries.push(entry);
    }
}

impl Tracer for Recorder {
    fn record_statement(&mut self, event: StatementTraceEvent<'_>) {
        self.push(TraceEntry {
            stage: event.stage,
            doc_id: Some(event.doc_id.to_owned()),
            policy_kind: Some(event.policy_kind),
            sid: event.sid.map(str::to_owned),
            effect: Some(event.effect),
            outcome: event.outcome,
            detail: event.detail.to_owned(),
        });
    }

    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, detail: &str) {
        self.push(TraceEntry {
            stage,
            doc_id: None,
            policy_kind: None,
            sid: None,
            effect: None,
            outcome,
            detail: detail.to_owned(),
        });
    }
}
