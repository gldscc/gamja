//! Thin DynamoDB protocol-error adapter over [`gateway_kit::sigv4::GatewaySigV4Authorizer`]
//! with lazy `dynamodb:LeadingKeys` context extraction.

pub use auth::sigv4::SigV4Request;
#[cfg(test)]
pub use auth::sigv4::{SigV4Credentials, sha256_hex};

use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    mapper::TargetOp,
};
use auth::{
    authz::LazyResourceContext,
    sigv4::{SigV4Error, SigV4ErrorKind},
};
use contracts::authz::ContextNeeds;
use gateway_kit::{
    security::{FrontDoorTransport, SecuritySyncTracker},
    sigv4::{GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput},
};
use http::HeaderMap;
use serde_json::Value;
use std::{net::IpAddr, sync::Arc};

const ALLOWED_SERVICES: &[&str] = &["dynamodb", "gamjavector"];

/// Authenticated caller identity attached to validated requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthIdentity {
    pub access_key: String,
    pub principal: String,
}

/// Optional per-request context passed to `SigV4Verifier` for lazy `LeadingKeys` / network conditions.
#[derive(Default)]
pub struct TableAuthContext<'a> {
    pub op: Option<TargetOp>,
    pub body: Option<&'a Value>,
    pub executor: Option<&'a Arc<dyn PartitionExecutor>>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
}

/// Thin DynamoDB SigV4 authenticator and `Authorizer` adapter over [`GatewaySigV4Authorizer`].
pub struct SigV4Verifier {
    inner: GatewaySigV4Authorizer,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        Ok(Self {
            inner: GatewaySigV4Authorizer::new(
                region,
                ALLOWED_SERVICES,
                max_clock_skew_secs,
                authority,
            ),
        })
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.inner = self.inner.with_sync_tracker(tracker);
        self
    }

    #[cfg(test)]
    pub fn with_trusted_proxy(mut self, proxy: gateway_kit::security::TrustedProxy) -> Self {
        self.inner = self.inner.with_trusted_proxy(proxy);
        self
    }

    /// Resolve effective client `source_ip` (`X-Forwarded-For`) and `aws:SecureTransport`
    /// (`X-Forwarded-Proto` / TLS) via the configured [`TrustedProxy`].
    pub fn resolve_transport(
        &self,
        peer: Option<IpAddr>,
        headers: &HeaderMap,
        direct_tls: bool,
    ) -> FrontDoorTransport {
        self.inner.resolve_transport(peer, headers, direct_tls)
    }

    pub async fn verify_and_authorize_ctx(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = model::time::now_secs();
        self.verify_and_authorize_ctx_at(request, action, table_name, is_write, ctx, now_secs)
            .await
    }

    pub async fn verify_and_authorize_ctx_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
        now_secs: u64,
    ) -> Result<AuthIdentity, DynamoError> {
        let verified = self
            .inner
            .verify_session_at(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
            )
            .await
            .map_err(map_gateway_error)?;

        let leading_ctx = match (ctx.op, table_name, ctx.body, ctx.executor) {
            (Some(op), Some(table), Some(body), Some(executor)) => {
                Some((op, table.to_owned(), body.clone(), Arc::clone(executor)))
            }
            _ => None,
        };
        let loader = move |needs: &ContextNeeds| -> model::Result<LazyResourceContext> {
            let mut leading_keys = Vec::new();
            if needs.needs_leading_keys
                && let Some((op, table, body, executor)) = leading_ctx.as_ref()
            {
                leading_keys =
                    crate::leading_keys::extract_for_table(*op, table, body, executor.as_ref());
            }
            Ok(LazyResourceContext {
                leading_keys,
                ..LazyResourceContext::default()
            })
        };

        self.inner
            .authorize_session_with_loader(
                &verified,
                SigV4AuthzInput {
                    passed_to_service: None,
                    action: action.to_owned(),
                    resource_arn: self.resource_arn(table_name),
                    resource_policy_json: None,
                    resource_policy_namespace: None,
                    transport: FrontDoorTransport {
                        source_ip: ctx.source_ip,
                        secure_transport: ctx.secure_transport,
                    },
                    deny_message: "caller policy denies requested table operation",
                },
                Some(loader),
            )
            .await
            .map_err(map_gateway_error)?;

        Ok(AuthIdentity {
            access_key: verified.access_key,
            principal: verified.session.credential.principal,
        })
    }

    pub fn resource_arn(&self, table_name: Option<&str>) -> String {
        match table_name {
            Some(t) => format!(
                "arn:aws:dynamodb:{}:000000000000:table/{t}",
                self.inner.region()
            ),
            None => "*".to_owned(),
        }
    }
}

fn map_gateway_error(err: GatewaySigV4Error) -> DynamoError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            DynamoError::access_denied("security state synchronization is stale")
        }
        GatewaySigV4Error::NoAuthority => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "unknown AWS access key",
        ),
        GatewaySigV4Error::SigV4(e) => map_sigv4_error(e),
        GatewaySigV4Error::InvalidHeader(msg) => DynamoError::validation(msg),
        GatewaySigV4Error::UnknownAccessKey => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "invalid or expired AWS access key",
        ),
        GatewaySigV4Error::TokenExpired => DynamoError::access_denied("security token expired"),
        GatewaySigV4Error::InvalidSecurityToken => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "invalid security token",
        ),
        GatewaySigV4Error::Quarantined => DynamoError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) | GatewaySigV4Error::Backend(msg) => {
            DynamoError::access_denied(msg)
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> DynamoError {
    match err.kind {
        SigV4ErrorKind::MissingAuthorization => {
            DynamoError::new(DynamoErrorCode::AccessDeniedException, err.message)
        }
        SigV4ErrorKind::InvalidHeader => DynamoError::validation(err.message),
        SigV4ErrorKind::MalformedAuthorization
        | SigV4ErrorKind::InvalidScope
        | SigV4ErrorKind::MissingDate
        | SigV4ErrorKind::InvalidDate
        | SigV4ErrorKind::ClockSkewExceeded
        | SigV4ErrorKind::PayloadDigestMismatch
        | SigV4ErrorKind::MissingSignedHeader
        | SigV4ErrorKind::SignatureMismatch => {
            DynamoError::new(DynamoErrorCode::InvalidSignatureException, err.message)
        }
    }
}

/// Sign an HTTP request with AWS SigV4 (used by tests and client helpers).
#[cfg(test)]
pub fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    let payload_hash = sha256_hex(body);
    let mut headers = vec![
        ("host", host),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date),
    ];
    if let Some(t) = target {
        headers.push((contracts::headers::amz::TARGET, t));
    }
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        "",
        &headers,
        amz_date,
        &payload_hash,
    )
}
