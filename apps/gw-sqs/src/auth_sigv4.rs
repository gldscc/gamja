//! Thin SQS protocol-error adapter over [`gateway_kit::sigv4::GatewaySigV4Authorizer`]
//! with queue resource-policy and anonymous-caller support.

#[cfg(test)]
pub use auth::sigv4::SigV4Credentials;
pub use auth::sigv4::SigV4Request;

use auth::sigv4::{SigV4Error, SigV4ErrorKind};
use contracts::sqs::SqsError;
use gateway_kit::{
    security::{FrontDoorTransport, SecuritySyncTracker},
    sigv4::{GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput},
};
use http::HeaderMap;
use std::{net::IpAddr, sync::Arc};

const ALLOWED_SERVICES: &[&str] = &["sqs"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthIdentity {
    pub access_key: String,
    pub principal: String,
    pub namespace: String,
}

#[derive(Clone, Debug, Default)]
pub struct SqsAuthContext {
    pub resource_arn: String,
    pub resource_policy_json: Option<String>,
    pub resource_policy_namespace: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
}

/// Thin SQS SigV4 verifier & IAM Authorizer wrapper over [`GatewaySigV4Authorizer`].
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

    pub fn region(&self) -> &str {
        self.inner.region()
    }

    /// Resolve effective client `source_ip` and `aws:SecureTransport`: forwarded headers are
    /// trusted only from a verified `PeerRole::Edge` mTLS principal (no IP/CIDR trust).
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&gateway_kit::http::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> FrontDoorTransport {
        self.inner.resolve_edge_transport(peer, principal, headers)
    }

    pub async fn verify_and_authorize(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        is_write: bool,
        ctx: SqsAuthContext,
    ) -> Result<AuthIdentity, SqsError> {
        let authz_input = SigV4AuthzInput {
            passed_to_service: None,
            source_arn: None,
            source_account: None,
            action: action.to_owned(),
            resource_arn: ctx.resource_arn,
            resource_policy_json: ctx.resource_policy_json,
            resource_policy_namespace: ctx.resource_policy_namespace.clone(),
            transport: FrontDoorTransport {
                source_ip: ctx.source_ip,
                secure_transport: ctx.secure_transport,
            },
            deny_message: "caller policy denies requested SQS operation",
        };

        if !request.headers.contains_key(http::header::AUTHORIZATION) {
            let anon_ns = ctx
                .resource_policy_namespace
                .unwrap_or_else(|| "root".to_owned());
            self.inner
                .authorize_anonymous(authz_input)
                .await
                .map_err(map_gateway_error)?;
            return Ok(AuthIdentity {
                access_key: String::new(),
                principal: "anonymous".to_owned(),
                namespace: anon_ns,
            });
        }

        let now_secs = model::time::now_secs();
        let verified = self
            .inner
            .verify_session_at(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
            )
            .await
            .map_err(map_gateway_error)?;

        let namespace = verified.namespace().to_owned();
        self.inner
            .authorize_session(&verified, authz_input)
            .await
            .map_err(map_gateway_error)?;

        Ok(AuthIdentity {
            access_key: verified.access_key,
            principal: verified.session.credential.principal,
            namespace,
        })
    }
}

fn map_gateway_error(err: GatewaySigV4Error) -> SqsError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            SqsError::access_denied("security state synchronization is stale")
        }
        GatewaySigV4Error::NoAuthority => SqsError::access_denied("unknown AWS access key"),
        GatewaySigV4Error::SigV4(e) => map_sigv4_error(e),
        GatewaySigV4Error::InvalidHeader(msg) => SqsError::invalid_param(msg),
        GatewaySigV4Error::UnknownAccessKey => {
            SqsError::access_denied("invalid or expired AWS access key")
        }
        GatewaySigV4Error::TokenExpired => SqsError::access_denied("security token expired"),
        GatewaySigV4Error::InvalidSecurityToken => {
            SqsError::access_denied("invalid security token")
        }
        GatewaySigV4Error::Quarantined => SqsError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) | GatewaySigV4Error::Backend(msg) => {
            SqsError::access_denied(msg)
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> SqsError {
    match err.kind {
        SigV4ErrorKind::MissingAuthorization => SqsError::access_denied(err.message),
        SigV4ErrorKind::InvalidHeader => SqsError::invalid_param(err.message),
        _ => SqsError::access_denied(err.message),
    }
}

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
    use auth::sigv4::sha256_hex;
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
