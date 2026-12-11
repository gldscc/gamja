use super::{
    ConditionTrace, Decision, EvalStage, EvalTrace, PolicySource, PolicySourceTrace, StageOutcome,
    StatementTrace, StatementTraceEvent, Tracer,
};
use crate::authz::policy::Effect;

/// Maximum number of statement trace entries retained by [`Recorder`].
pub const MAX_TRACE_ENTRIES: usize = 2_000;

/// Bounded trace recorder used on the deny path, `POST /auth/v1/authz/explain`, and `gamja authz explain`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recorder {
    sources: Vec<PolicySourceTrace>,
    current_source: Option<usize>,
    pending_conditions: Vec<ConditionTrace>,
    statement_count: usize,
    deciding_stage: Option<EvalStage>,
    truncated: bool,
}

impl Recorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn statement_count(&self) -> usize {
        self.statement_count
    }

    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn sources(&self) -> &[PolicySourceTrace] {
        &self.sources
    }

    /// Finalize this recorder into a structured [`EvalTrace`] for `decision`.
    pub fn into_eval_trace(self, decision: Decision) -> EvalTrace {
        EvalTrace {
            decision: decision.without_trace(),
            deciding_stage: self.deciding_stage.unwrap_or(EvalStage::FinalDecision),
            sources: self.sources,
            truncated: self.truncated,
        }
    }

    fn ensure_source(&mut self, source: PolicySource, policy_arn: &str) -> Option<usize> {
        if let Some(idx) = self.current_source
            && let Some(cur) = self.sources.get(idx)
            && cur.source == source
            && cur.policy_arn == policy_arn
        {
            return Some(idx);
        }
        if let Some(idx) = self
            .sources
            .iter()
            .position(|s| s.source == source && s.policy_arn == policy_arn)
        {
            self.current_source = Some(idx);
            return Some(idx);
        }
        if self.statement_count >= MAX_TRACE_ENTRIES {
            return None;
        }
        let idx = self.sources.len();
        self.sources.push(PolicySourceTrace {
            source,
            policy_arn: policy_arn.to_owned(),
            hidden: false,
            statements: Vec::new(),
        });
        self.current_source = Some(idx);
        Some(idx)
    }

    fn evict_one_non_deciding_statement(&mut self) -> bool {
        for src_idx in (0..self.sources.len()).rev() {
            if let Some(stmt_idx) = self.sources[src_idx]
                .statements
                .iter()
                .rposition(|st| !(st.effect == Effect::Deny && st.outcome == StageOutcome::Denied))
            {
                self.sources[src_idx].statements.remove(stmt_idx);
                self.statement_count -= 1;
                if self.sources[src_idx].statements.is_empty() {
                    self.sources.remove(src_idx);
                    self.current_source = match self.current_source {
                        Some(cur) if cur == src_idx => None,
                        Some(cur) if cur > src_idx => Some(cur - 1),
                        other => other,
                    };
                }
                return true;
            }
        }
        false
    }
}

impl Tracer for Recorder {
    const ENABLED: bool = true;

    fn on_source(&mut self, source: PolicySource, policy_arn: &str) {
        self.pending_conditions.clear();
        let _ = self.ensure_source(source, policy_arn);
    }

    fn on_condition(&mut self, trace: ConditionTrace) {
        // Keep conditions for the statement currently being evaluated even at the statement cap
        // so a deciding explicit-deny statement beyond entry 2,000 retains its full condition trace.
        // `record_statement` drains `pending_conditions` on every statement; the bound guards
        // against unbounded growth if called directly without `record_statement`.
        if self.pending_conditions.len() >= MAX_TRACE_ENTRIES {
            self.truncated = true;
            return;
        }
        self.pending_conditions.push(trace);
    }

    fn record_statement(&mut self, event: StatementTraceEvent<'_>) {
        let conditions = std::mem::take(&mut self.pending_conditions);
        let is_deciding_explicit_deny =
            event.effect == Effect::Deny && event.outcome == StageOutcome::Denied;
        if self.statement_count >= MAX_TRACE_ENTRIES {
            self.truncated = true;
            if !is_deciding_explicit_deny || !self.evict_one_non_deciding_statement() {
                return;
            }
        }
        let Some(idx) = self.ensure_source(event.source, event.policy_arn) else {
            self.truncated = true;
            return;
        };
        self.sources[idx].statements.push(StatementTrace {
            sid: event.sid.map(str::to_owned),
            effect: event.effect,
            action_match: event.action_match,
            resource_match: event.resource_match,
            principal_match: event.principal_match,
            conditions,
            outcome: event.outcome,
        });
        self.statement_count += 1;
    }

    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, _detail: &str) {
        if matches!(outcome, StageOutcome::Allowed | StageOutcome::Denied) {
            self.deciding_stage = Some(stage);
        }
    }
}
