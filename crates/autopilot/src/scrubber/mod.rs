//! Deterministic outbound secret & PII scrubber (`[REDACTED:<KIND>]`) for LLM payloads.

mod patterns;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Categories of secrets or PII scrubbed before any payload leaves to an LLM endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RedactionKind {
    PemPrivateKey,
    UrlUserinfo,
    BearerToken,
    Jwt,
    ApiKey,
    GithubToken,
    AwsKey,
    Secret,
    Email,
    Ssn,
    CreditCard,
}

impl RedactionKind {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "[REDACTED:PEM_PRIVATE_KEY]",
            Self::UrlUserinfo => "[REDACTED:URL_USERINFO]",
            Self::BearerToken => "[REDACTED:BEARER_TOKEN]",
            Self::Jwt => "[REDACTED:JWT]",
            Self::ApiKey => "[REDACTED:API_KEY]",
            Self::GithubToken => "[REDACTED:GITHUB_TOKEN]",
            Self::AwsKey => "[REDACTED:AWS_KEY]",
            Self::Secret => "[REDACTED:SECRET]",
            Self::Email => "[REDACTED:EMAIL]",
            Self::Ssn => "[REDACTED:SSN]",
            Self::CreditCard => "[REDACTED:CREDIT_CARD]",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::UrlUserinfo => "URL_USERINFO",
            Self::BearerToken => "BEARER_TOKEN",
            Self::Jwt => "JWT",
            Self::ApiKey => "API_KEY",
            Self::GithubToken => "GITHUB_TOKEN",
            Self::AwsKey => "AWS_KEY",
            Self::Secret => "SECRET",
            Self::Email => "EMAIL",
            Self::Ssn => "SSN",
            Self::CreditCard => "CREDIT_CARD",
        }
    }
}

/// Summary of redactions applied to an outbound diagnostic or prompt payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub total_redactions: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
}

impl ScrubReport {
    pub fn record(&mut self, kind: RedactionKind, count: usize) {
        if count == 0 {
            return;
        }
        self.total_redactions += count;
        *self
            .counts_by_kind
            .entry(kind.name().to_owned())
            .or_insert(0) += count;
    }

    pub fn merge(&mut self, other: &Self) {
        self.total_redactions += other.total_redactions;
        for (k, v) in &other.counts_by_kind {
            *self.counts_by_kind.entry(k.clone()).or_insert(0) += *v;
        }
    }

    pub fn had_redactions(&self) -> bool {
        self.total_redactions > 0
    }
}

/// Result of running [`scrub_outbound`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubOutcome {
    pub sanitized: String,
    pub report: ScrubReport,
}

/// Deterministically redact credentials, tokens, keys, URL userinfo, JWTs, and PII
/// into `[REDACTED:<KIND>]` placeholders before any payload can leave to an LLM client.
pub fn scrub_outbound(input: &str) -> ScrubOutcome {
    let mut report = ScrubReport::default();
    let mut text = patterns::redact_pem_private_keys(input, &mut report);
    text = patterns::redact_url_userinfo(&text, &mut report);
    text = patterns::redact_bearer_tokens(&text, &mut report);
    text = patterns::redact_jwts(&text, &mut report);
    text = patterns::redact_prefixed_keys(&text, &mut report);
    text = patterns::redact_kv_secrets(&text, &mut report);
    text = patterns::redact_emails(&text, &mut report);
    text = patterns::redact_ssns(&text, &mut report);
    text = patterns::redact_credit_cards(&text, &mut report);
    ScrubOutcome {
        sanitized: text,
        report,
    }
}

/// Recursively scrub all string values inside a JSON value.
pub fn scrub_json_value(value: &serde_json::Value) -> (serde_json::Value, ScrubReport) {
    let mut report = ScrubReport::default();
    let scrubbed = scrub_json_inner(value, &mut report);
    (scrubbed, report)
}

fn scrub_json_inner(value: &serde_json::Value, report: &mut ScrubReport) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let outcome = scrub_outbound(s);
            report.merge(&outcome.report);
            serde_json::Value::String(outcome.sanitized)
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| scrub_json_inner(item, report))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let k_out = scrub_outbound(k);
                report.merge(&k_out.report);
                let v_out = if is_sensitive_json_key(k) {
                    redact_sensitive_json_value(v, report)
                } else {
                    scrub_json_inner(v, report)
                };
                out.insert(k_out.sanitized, v_out);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "private_key"
            | "access_key"
            | "secret_key"
            | "client_secret"
            | "bearer_token"
    )
}

fn redact_sensitive_json_value(
    value: &serde_json::Value,
    report: &mut ScrubReport,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() || s.starts_with("[REDACTED:") {
                serde_json::Value::String(s.clone())
            } else {
                report.record(RedactionKind::Secret, 1);
                serde_json::Value::String(RedactionKind::Secret.tag().to_owned())
            }
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| redact_sensitive_json_value(item, report))
                .collect(),
        ),
        serde_json::Value::Object(_) => scrub_json_inner(value, report),
        other => other.clone(),
    }
}
