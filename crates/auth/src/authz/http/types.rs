//! Request/response DTOs and query parsing helpers for `/auth/v1/authz/*`.

use crate::authz::{
    bootstrap::PolicyDocInput,
    types::{
        PolicyValidationOutcome, ValidatedPolicyJson, default_root_ns, default_session_secs,
        validate_policy_doc_and_lint,
    },
};
use bytes::Bytes;
use contracts::{
    authz::{LintReport, PolicyKind},
    serde_defaults::default_true,
    validation::MAX_CONFIG_BYTES,
};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct QueryOpts {
    pub(super) limit: usize,
    pub(super) cursor: Option<String>,
    pub(super) namespace: Option<String>,
    pub(super) validate: bool,
    pub(super) dry_run: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpNamespaceBody {
    #[serde(default)]
    pub(super) namespace: Option<String>,
    #[serde(default)]
    pub(super) display_name: Option<String>,
    #[serde(default)]
    pub(super) description: Option<String>,
    #[serde(default)]
    pub(super) boundary_policy_json: Option<PolicyDocInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpBoundaryBody {
    pub(super) policy_json: PolicyDocInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpPolicyBody {
    #[serde(default)]
    pub(super) namespace: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) description: Option<String>,
    pub(super) policy_json: PolicyDocInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpRoleBody {
    #[serde(default)]
    pub(super) namespace: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) description: Option<String>,
    pub(super) trust_policy_json: PolicyDocInput,
    #[serde(default)]
    pub(super) attached_policies: Vec<String>,
    #[serde(default)]
    pub(super) inline_policy_json: Option<PolicyDocInput>,
    #[serde(default)]
    pub(super) permission_boundary: Option<String>,
    #[serde(default = "default_session_secs")]
    pub(super) max_session_secs: u64,
    #[serde(default)]
    pub(super) allow_console_admin: bool,
    #[serde(default = "default_true")]
    pub(super) enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpResourcePolicyBody {
    #[serde(default)]
    pub(super) bucket: Option<String>,
    #[serde(default = "default_root_ns")]
    pub(super) authoring_namespace: String,
    pub(super) policy_json: PolicyDocInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpExplainBody {
    #[serde(default)]
    pub(super) role_arn: Option<String>,
    #[serde(default)]
    pub(super) principal_arn: Option<String>,
    #[serde(default)]
    pub(super) session_name: Option<String>,
    pub(super) action: String,
    pub(super) resource: String,
    #[serde(default)]
    pub(super) source_ip: Option<std::net::IpAddr>,
    #[serde(default)]
    pub(super) secure_transport: Option<bool>,
    #[serde(default)]
    pub(super) tags: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) claims: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(super) s3_prefix: Option<String>,
    #[serde(default)]
    pub(super) s3_delimiter: Option<String>,
    #[serde(default)]
    pub(super) session_policy: Option<PolicyDocInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpCapabilitiesCheck {
    pub(super) action: String,
    pub(super) resource: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpCapabilitiesBody {
    #[serde(default)]
    pub(super) role_arn: Option<String>,
    pub(super) checks: Vec<HttpCapabilitiesCheck>,
}

#[derive(Serialize)]
pub(super) struct ActionCatalogItem {
    pub(super) name: &'static str,
    pub(super) resource_type: &'static str,
    pub(super) read_only: bool,
    pub(super) context_keys: &'static [&'static str],
}

#[derive(Serialize)]
struct ValidateFailureBody {
    error: String,
    lint: LintReport,
}

pub(super) fn parse_query_opts(query: &str) -> Result<QueryOpts> {
    let mut opts = QueryOpts {
        limit: 100,
        ..Default::default()
    };
    for (k, v) in model::encoding::parse_urlencoded_map(query.as_bytes(), 64) {
        match k.as_str() {
            "limit" => {
                opts.limit = v
                    .parse::<usize>()
                    .map_err(|_| Error::InvalidArgument("invalid limit query parameter".into()))?;
            }
            "cursor" if !v.is_empty() => opts.cursor = Some(v),
            "namespace" if !v.is_empty() => opts.namespace = Some(v),
            "validate" => opts.validate = v == "true" || v == "1",
            "dry_run" => opts.dry_run = v == "true" || v == "1",
            _ => {}
        }
    }
    Ok(opts)
}

pub(super) async fn read_authz_json_body<T: serde::de::DeserializeOwned, B>(
    request: Request<B>,
) -> Result<T>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let raw = streaming::http::collect_limited_body(request.into_body(), MAX_CONFIG_BYTES)
        .await
        .map_err(Error::from)?;
    serde_json::from_slice(&raw)
        .map_err(|e| Error::InvalidArgument(format!("invalid authz JSON body: {e}").into()))
}

fn validation_error_response(report: LintReport) -> Result<Response<Full<Bytes>>> {
    let msg = report
        .issues
        .first()
        .map(|i| i.message.clone())
        .unwrap_or_else(|| "policy validation failed".to_owned());
    let mut resp = crate::http::wire::json(&ValidateFailureBody {
        error: msg,
        lint: report,
    })?;
    *resp.status_mut() = http::StatusCode::BAD_REQUEST;
    Ok(resp)
}

pub(super) type PolicyHttpValidation =
    std::result::Result<(ValidatedPolicyJson, Option<LintReport>), Response<Full<Bytes>>>;

pub(super) fn validate_policy_or_lint_error(
    json: String,
    kind: PolicyKind,
    validate: bool,
) -> Result<PolicyHttpValidation> {
    match validate_policy_doc_and_lint(json, kind, validate)? {
        PolicyValidationOutcome::Valid { policy, lint } => Ok(Ok((policy, lint))),
        PolicyValidationOutcome::LintFailed(report) => Ok(Err(validation_error_response(report)?)),
    }
}

pub(super) fn reject_unsupported_dry_run(opts: &QueryOpts) -> Result<()> {
    if opts.dry_run {
        return Err(Error::InvalidArgument(
            "dry_run is not supported for this operation".into(),
        ));
    }
    Ok(())
}

pub(super) fn dry_run_namespace_reply(
    namespace: &str,
    lint: Option<LintReport>,
) -> Result<Response<Full<Bytes>>> {
    crate::http::wire::json(&serde_json::json!({
        "dry_run": true,
        "namespace": namespace,
        "lint": lint,
    }))
}

pub(super) fn dry_run_entity_reply(
    namespace: &str,
    name: &str,
    lint: Option<LintReport>,
) -> Result<Response<Full<Bytes>>> {
    crate::http::wire::json(&serde_json::json!({
        "dry_run": true,
        "namespace": namespace,
        "name": name,
        "lint": lint,
    }))
}

pub(super) fn split_ns_entity(tail: &str) -> Result<(&str, &str)> {
    let Some((ns, name)) = tail.split_once('/') else {
        return Err(Error::NotFound);
    };
    if ns.is_empty() || name.is_empty() || name.contains('/') {
        return Err(Error::NotFound);
    }
    Ok((ns, name))
}

pub(super) fn extract_resource_bucket(subpath: &str) -> Result<&str> {
    let tail = subpath.strip_prefix("/resource-policies/").unwrap_or("");
    let bucket = tail.strip_prefix("s3/").unwrap_or(tail);
    if bucket.is_empty() || bucket.contains('/') {
        return Err(Error::NotFound);
    }
    Ok(bucket)
}
