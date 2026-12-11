//! Monomorphizable evaluation tracer (`NoTrace` zero-cost hot path & bounded `Recorder`)
//! plus structured [`EvalTrace`], [`DenyReason`], and [`Decision`] contracts.

use super::{
    condition::{
        BaseOp, CidrBlock, CompiledCondition, CompiledConditionValue, ConditionKey, ConditionOp,
        SetQualifier,
    },
    condition_eval::ConditionOutcome,
    policy::Effect,
};
use model::time::format_rfc3339_utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum number of statement trace entries retained by [`Recorder`].
pub const MAX_TRACE_ENTRIES: usize = 2_000;

/// Canonical authorization failure classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyKind {
    Credential,
    Quarantine,
    Staleness,
    ExplicitDeny,
    ImplicitDeny,
    AuthoringBoundary,
    PermissionBoundary,
    SessionPolicy,
}

/// Canonical authorization failure reason with optional deny-path [`EvalTrace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyReason {
    pub kind: DenyKind,
    pub trace: Option<Box<EvalTrace>>,
}

impl DenyReason {
    pub const CREDENTIAL: Self = Self::new(DenyKind::Credential);
    pub const QUARANTINE: Self = Self::new(DenyKind::Quarantine);
    pub const STALENESS: Self = Self::new(DenyKind::Staleness);
    pub const EXPLICIT_DENY: Self = Self::new(DenyKind::ExplicitDeny);
    pub const IMPLICIT_DENY: Self = Self::new(DenyKind::ImplicitDeny);
    pub const AUTHORING_BOUNDARY: Self = Self::new(DenyKind::AuthoringBoundary);
    pub const PERMISSION_BOUNDARY: Self = Self::new(DenyKind::PermissionBoundary);
    pub const SESSION_POLICY: Self = Self::new(DenyKind::SessionPolicy);

    pub const fn new(kind: DenyKind) -> Self {
        Self { kind, trace: None }
    }

    pub fn with_trace(mut self, trace: EvalTrace) -> Self {
        self.trace = Some(Box::new(trace));
        self
    }

    pub const fn kind(&self) -> DenyKind {
        self.kind
    }

    pub fn trace(&self) -> Option<&EvalTrace> {
        self.trace.as_deref()
    }
}

impl From<DenyKind> for DenyReason {
    fn from(kind: DenyKind) -> Self {
        Self::new(kind)
    }
}

impl Serialize for DenyReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(ref trace) = self.trace {
            let mut state = serializer.serialize_struct("DenyReason", 2)?;
            state.serialize_field("kind", &self.kind)?;
            state.serialize_field("trace", trace)?;
            state.end()
        } else {
            self.kind.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for DenyReason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireDenyReason {
            Kind(DenyKind),
            Detailed {
                kind: DenyKind,
                #[serde(default)]
                trace: Option<Box<EvalTrace>>,
            },
        }
        match WireDenyReason::deserialize(deserializer)? {
            WireDenyReason::Kind(kind) => Ok(Self::new(kind)),
            WireDenyReason::Detailed { kind, trace } => Ok(Self { kind, trace }),
        }
    }
}

/// Final authorization decision returned by `Authorizer`, `evaluate`, and `evaluate_trust_policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub const fn deny_kind(&self) -> Option<DenyKind> {
        match self {
            Self::Allow => None,
            Self::Deny(reason) => Some(reason.kind),
        }
    }

    pub fn trace(&self) -> Option<&EvalTrace> {
        match self {
            Self::Allow => None,
            Self::Deny(reason) => reason.trace(),
        }
    }

    /// Return this decision without any attached [`EvalTrace`].
    pub fn without_trace(&self) -> Self {
        match self {
            Self::Allow => Self::Allow,
            Self::Deny(reason) => Self::Deny(DenyReason::new(reason.kind)),
        }
    }
}

/// Evaluation stage recorded during `Authorizer`, `evaluate`, and `evaluate_trust_policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalStage {
    Credential,
    Quarantine,
    Staleness,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Matched,
    NotMatched,
    Blocked,
    Allowed,
    Denied,
}

/// Policy attachment source recorded in [`PolicySourceTrace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    Identity,
    Resource,
    PermissionBoundary,
    SessionPolicy,
    Scp,
}

/// Sensitivity classification for condition context values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    /// Visible to any authorized trace viewer (e.g. `aws:SecureTransport`).
    Public,
    /// Visible only to viewers in the same namespace/account (e.g. `aws:SourceIp`).
    SameAccount,
    /// Always redacted and never retained in traces (e.g. `sts:ExternalId`).
    Sensitive,
}

/// Value wrapper marking condition context values from sensitive keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Redactable<T> {
    /// Non-sensitive value (or same-account value authorized for this viewer).
    Value(T),
    /// Value from a same-account-restricted context key (e.g. `aws:SourceIp`).
    SameAccount(T),
    /// Redacted placeholder for sensitive or out-of-scope context values.
    Redacted,
}

impl<T> Redactable<T> {
    pub fn from_value(sensitivity: Sensitivity, value: T) -> Self {
        match sensitivity {
            Sensitivity::Public => Self::Value(value),
            Sensitivity::SameAccount => Self::SameAccount(value),
            Sensitivity::Sensitive => Self::Redacted,
        }
    }

    pub fn as_value(&self) -> Option<&T> {
        match self {
            Self::Value(v) | Self::SameAccount(v) => Some(v),
            Self::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self, Self::Redacted)
    }

    pub const fn is_sensitive(&self) -> bool {
        matches!(self, Self::SameAccount(_) | Self::Redacted)
    }

    /// Apply viewer-scope redaction: promotes [`Self::SameAccount`] to [`Self::Value`] when
    /// `same_account` is true, otherwise replaces it with [`Self::Redacted`].
    pub fn redact_for_viewer(&mut self, same_account: bool) {
        let prev = std::mem::replace(self, Self::Redacted);
        *self = match prev {
            Self::Value(v) => Self::Value(v),
            Self::SameAccount(v) if same_account => Self::Value(v),
            Self::SameAccount(_) | Self::Redacted => Self::Redacted,
        };
    }
}

impl Redactable<String> {
    pub fn as_str(&self) -> Option<&str> {
        self.as_value().map(String::as_str)
    }
}

/// Detailed condition evaluation trace for a single statement predicate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionTrace {
    pub operator: String,
    pub key: String,
    pub if_exists: bool,
    pub expected: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<Redactable<String>>,
    pub result: ConditionOutcome,
}

/// Complete per-statement evaluation trace within a [`PolicySourceTrace`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementTrace {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub effect: Effect,
    pub action_match: bool,
    pub resource_match: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<ConditionTrace>,
    pub outcome: StageOutcome,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Trace of all statements evaluated from a single policy source document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySourceTrace {
    pub source: PolicySource,
    pub policy_arn: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<StatementTrace>,
}

/// Complete evaluator trace produced by [`Recorder`] on the deny path and `/auth/v1/authz/explain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalTrace {
    pub decision: Decision,
    pub deciding_stage: EvalStage,
    pub sources: Vec<PolicySourceTrace>,
    #[serde(default)]
    pub truncated: bool,
}

/// Lightweight borrowed event passed to [`Tracer::record_statement`].
#[derive(Clone, Copy, Debug)]
pub struct StatementTraceEvent<'a> {
    pub stage: EvalStage,
    pub source: PolicySource,
    pub policy_arn: &'a str,
    pub sid: Option<&'a str>,
    pub effect: Effect,
    pub action_match: bool,
    pub resource_match: bool,
    pub principal_match: Option<bool>,
    pub outcome: StageOutcome,
}

/// Zero-overhead monomorphizable policy evaluation trace sink.
pub trait Tracer {
    /// Compile-time flag so `NoTrace` eliminates all trace collection and full-statement scans.
    const ENABLED: bool;

    fn on_source(&mut self, source: PolicySource, policy_arn: &str);
    fn on_condition(&mut self, trace: ConditionTrace);
    fn record_statement(&mut self, event: StatementTraceEvent<'_>);
    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, detail: &str);
}

/// Zero-sized no-op tracer used on the production hot path.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTrace;

impl Tracer for NoTrace {
    const ENABLED: bool = false;

    #[inline(always)]
    fn on_source(&mut self, _source: PolicySource, _policy_arn: &str) {}

    #[inline(always)]
    fn on_condition(&mut self, _trace: ConditionTrace) {}

    #[inline(always)]
    fn record_statement(&mut self, _event: StatementTraceEvent<'_>) {}

    #[inline(always)]
    fn record_stage(&mut self, _stage: EvalStage, _outcome: StageOutcome, _detail: &str) {}
}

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

/// Build a [`ConditionTrace`] from a compiled condition, resolved context values, and outcome.
pub(super) fn build_condition_trace(
    cond: &CompiledCondition,
    ctx_vals: &[&str],
    result: ConditionOutcome,
) -> ConditionTrace {
    let sensitivity = condition_key_sensitivity(&cond.key);
    let actual = if ctx_vals.is_empty() {
        None
    } else {
        Some(Redactable::from_value(sensitivity, ctx_vals.join(", ")))
    };
    ConditionTrace {
        operator: format_condition_op(cond.op),
        key: format_condition_key(&cond.key),
        if_exists: cond.op.if_exists,
        expected: cond.values.iter().map(format_condition_value).collect(),
        actual,
        result,
    }
}

pub(super) fn format_condition_op(op: ConditionOp) -> String {
    let base = match op.base {
        BaseOp::StringEquals => "StringEquals",
        BaseOp::StringNotEquals => "StringNotEquals",
        BaseOp::StringEqualsIgnoreCase => "StringEqualsIgnoreCase",
        BaseOp::StringNotEqualsIgnoreCase => "StringNotEqualsIgnoreCase",
        BaseOp::StringLike => "StringLike",
        BaseOp::StringNotLike => "StringNotLike",
        BaseOp::ArnEquals => "ArnEquals",
        BaseOp::ArnNotEquals => "ArnNotEquals",
        BaseOp::ArnLike => "ArnLike",
        BaseOp::ArnNotLike => "ArnNotLike",
        BaseOp::NumericEquals => "NumericEquals",
        BaseOp::NumericNotEquals => "NumericNotEquals",
        BaseOp::NumericLessThan => "NumericLessThan",
        BaseOp::NumericLessThanEquals => "NumericLessThanEquals",
        BaseOp::NumericGreaterThan => "NumericGreaterThan",
        BaseOp::NumericGreaterThanEquals => "NumericGreaterThanEquals",
        BaseOp::DateEquals => "DateEquals",
        BaseOp::DateNotEquals => "DateNotEquals",
        BaseOp::DateLessThan => "DateLessThan",
        BaseOp::DateLessThanEquals => "DateLessThanEquals",
        BaseOp::DateGreaterThan => "DateGreaterThan",
        BaseOp::DateGreaterThanEquals => "DateGreaterThanEquals",
        BaseOp::Bool => "Bool",
        BaseOp::IpAddress => "IpAddress",
        BaseOp::NotIpAddress => "NotIpAddress",
        BaseOp::Null => "Null",
    };
    match op.set {
        SetQualifier::Single => base.to_owned(),
        SetQualifier::ForAnyValue => format!("ForAnyValue:{base}"),
        SetQualifier::ForAllValues => format!("ForAllValues:{base}"),
    }
}

/// Format a [`ConditionKey`] into its canonical IAM condition key name.
pub fn format_condition_key(key: &ConditionKey) -> String {
    match key {
        ConditionKey::AwsSourceIp => "aws:SourceIp".to_owned(),
        ConditionKey::AwsSourceArn => "aws:SourceArn".to_owned(),
        ConditionKey::AwsSourceAccount => "aws:SourceAccount".to_owned(),
        ConditionKey::AwsSecureTransport => "aws:SecureTransport".to_owned(),
        ConditionKey::AwsCurrentTime => "aws:CurrentTime".to_owned(),
        ConditionKey::AwsEpochTime => "aws:EpochTime".to_owned(),
        ConditionKey::AwsPrincipalArn => "aws:PrincipalArn".to_owned(),
        ConditionKey::AwsPrincipalTag(k) => format!("aws:PrincipalTag/{k}"),
        ConditionKey::AwsRequestTag(k) => format!("aws:RequestTag/{k}"),
        ConditionKey::AwsTagKeys => "aws:TagKeys".to_owned(),
        ConditionKey::AwsResourceTag(k) => format!("aws:ResourceTag/{k}"),
        ConditionKey::S3ExistingObjectTag(k) => format!("s3:ExistingObjectTag/{k}"),
        ConditionKey::AwsUserId => "aws:userid".to_owned(),
        ConditionKey::GamjaNamespace => "gamja:namespace".to_owned(),
        ConditionKey::GamjaIssuer => "gamja:issuer".to_owned(),
        ConditionKey::GamjaSub => "gamja:sub".to_owned(),
        ConditionKey::GamjaAud => "gamja:aud".to_owned(),
        ConditionKey::GamjaClaim(k) => format!("gamja:claim/{k}"),
        ConditionKey::GamjaTargetRoleName => "gamja:target_role_name".to_owned(),
        ConditionKey::GamjaAuthMethod => "gamja:AuthMethod".to_owned(),
        ConditionKey::GamjaAllowConsoleAdmin => "gamja:allow_console_admin".to_owned(),
        ConditionKey::GamjaEmailVerified => "gamja:email_verified".to_owned(),
        ConditionKey::S3Prefix => "s3:prefix".to_owned(),
        ConditionKey::S3Delimiter => "s3:delimiter".to_owned(),
        ConditionKey::S3MaxKeys => "s3:max-keys".to_owned(),
        ConditionKey::DynamoDbLeadingKeys => "dynamodb:LeadingKeys".to_owned(),
        ConditionKey::StsExternalId => "sts:ExternalId".to_owned(),
        ConditionKey::StsRoleSessionName => "sts:RoleSessionName".to_owned(),
        ConditionKey::StsSourceIdentity => "sts:SourceIdentity".to_owned(),
        ConditionKey::IamPassedToService => "iam:PassedToService".to_owned(),
        ConditionKey::OidcIssuerSub(hp) => format!("{hp}:sub"),
        ConditionKey::OidcIssuerAud(hp) => format!("{hp}:aud"),
    }
}

/// Classify the trace sensitivity of a [`ConditionKey`].
pub fn condition_key_sensitivity(key: &ConditionKey) -> Sensitivity {
    match key {
        ConditionKey::StsExternalId => Sensitivity::Sensitive,
        ConditionKey::AwsSourceIp => Sensitivity::SameAccount,
        ConditionKey::GamjaClaim(name) if is_sensitive_key_name(name) => Sensitivity::Sensitive,
        ConditionKey::GamjaClaim(_) => Sensitivity::SameAccount,
        ConditionKey::AwsPrincipalTag(name)
        | ConditionKey::AwsRequestTag(name)
        | ConditionKey::AwsResourceTag(name)
        | ConditionKey::S3ExistingObjectTag(name)
            if is_sensitive_key_name(name) =>
        {
            Sensitivity::Sensitive
        }
        _ => Sensitivity::Public,
    }
}

fn is_sensitive_key_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "token",
        "password",
        "passwd",
        "credential",
        "private",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn format_condition_value(val: &CompiledConditionValue) -> String {
    match val {
        CompiledConditionValue::Template(tpl) => tpl.raw.clone(),
        CompiledConditionValue::Number(n) => n.to_string(),
        CompiledConditionValue::DateEpochSecs(secs) => format_rfc3339_utc(*secs),
        CompiledConditionValue::Bool(b) => (if *b { "true" } else { "false" }).to_owned(),
        CompiledConditionValue::Cidr(cidr) => match *cidr {
            CidrBlock::V4 { network, mask } => {
                format!("{}/{}", Ipv4Addr::from(network), mask.count_ones())
            }
            CidrBlock::V6 { network, mask } => {
                format!("{}/{}", Ipv6Addr::from(network), mask.count_ones())
            }
        },
    }
}
