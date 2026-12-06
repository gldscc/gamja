//! AWS SigV4 HMAC-SHA256 verification via `auth::sigv4`, `crates/auth` credential lookup,
//! and unified `auth::authz::Authorizer` evaluation with lazy `dynamodb:LeadingKeys` context.

pub use auth::sigv4::SigV4Request;
#[cfg(test)]
pub use auth::sigv4::{SigV4Credentials, sha256_hex};
use contracts::authz::ContextNeeds;

use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    mapper::TargetOp,
};
use auth::{
    authz::{Authorizer, LazyResourceContext, LazyTagLoader},
    sigv4::{SigV4Error, SigV4ErrorKind},
};
use contracts::authz::Principal;
use gateway_kit::security::SecuritySyncTracker;
use http::HeaderMap;
use model::{crypto::ct_eq, time::now_ms};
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

/// SigV4 authenticator and `Authorizer` verifier backed exclusively by `auth::Authority`.
pub struct SigV4Verifier {
    sigv4: auth::sigv4::SigV4Verifier,
    region: String,
    require_sigv4: bool,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        require_sigv4: bool,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        let region = region.into();
        let sigv4 =
            auth::sigv4::SigV4Verifier::new(region.clone(), ALLOWED_SERVICES, max_clock_skew_secs);
        Ok(Self {
            sigv4,
            region,
            require_sigv4,
            authority,
            sync_tracker: None,
        })
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    #[cfg(test)]
    pub async fn verify_and_authorize_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        now_secs: u64,
    ) -> Result<AuthIdentity, DynamoError> {
        self.verify_and_authorize_ctx_at(
            request,
            action,
            table_name,
            is_write,
            &TableAuthContext::default(),
            now_secs,
        )
        .await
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
        if !self.require_sigv4 && !request.headers.contains_key(http::header::AUTHORIZATION) {
            return Ok(AuthIdentity {
                access_key: "anonymous".to_owned(),
                principal: "anonymous".to_owned(),
            });
        }
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(DynamoError::access_denied(
                "security state synchronization is stale",
            ));
        }

        let validated = self
            .sigv4
            .parse_and_validate_at(request, now_secs)
            .map_err(map_sigv4_error)?;

        let supplied_token = header_str(request.headers, contracts::headers::amz::SECURITY_TOKEN)?;
        let resource = self.resource_arn(table_name);
        let access_key = validated.access_key();

        let Some(authority) = &self.authority else {
            return Err(DynamoError::new(
                DynamoErrorCode::UnrecognizedClientException,
                "unknown AWS access key",
            ));
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| DynamoError::access_denied(e.to_string()))?
            .ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid or expired AWS access key",
                )
            })?;

        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(DynamoError::access_denied("security token expired"));
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(supplied)) if ct_eq(expected.as_bytes(), supplied.as_bytes()) => {
            }
            (None, None) => {}
            _ => {
                return Err(DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid security token",
                ));
            }
        }
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(map_sigv4_error)?;

        if authority.is_quarantined(access_key) && (is_write || authority.quarantine_blocks_reads())
        {
            return Err(DynamoError::access_denied(contracts::QUARANTINED_MSG));
        }

        if let Some(principal) = session.authz_principal().cloned() {
            authorize_via_authorizer(
                Arc::clone(authority.authorizer()),
                principal,
                action,
                &resource,
                (session.inline_policy_json(), session.session_policy_json()),
                table_name,
                ctx,
            )
            .await?;
        } else {
            let allowed = session
                .allows(action, &resource)
                .map_err(|e| DynamoError::access_denied(e.to_string()))?;
            if !allowed {
                return Err(DynamoError::access_denied(
                    "caller policy denies requested table operation",
                ));
            }
        }

        Ok(AuthIdentity {
            access_key: access_key.to_owned(),
            principal: session.credential.principal,
        })
    }

    pub fn resource_arn(&self, table_name: Option<&str>) -> String {
        match table_name {
            Some(t) => format!("arn:aws:dynamodb:{}:000000000000:table/{t}", self.region),
            None => "*".to_owned(),
        }
    }
}

async fn authorize_via_authorizer(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    action: &str,
    resource: &str,
    policies: (Option<&str>, Option<&str>),
    table_name: Option<&str>,
    ctx: &TableAuthContext<'_>,
) -> Result<(), DynamoError> {
    let action_owned = action.to_owned();
    let resource_owned = resource.to_owned();
    let inline_policy_owned = policies.0.map(str::to_owned);
    let session_policy_owned = policies.1.map(str::to_owned);
    let source_ip = ctx.source_ip;
    let secure_transport = ctx.secure_transport;
    let leading_ctx = match (ctx.op, table_name, ctx.body, ctx.executor) {
        (Some(op), Some(table), Some(body), Some(executor)) => {
            Some((op, table.to_owned(), body.clone(), Arc::clone(executor)))
        }
        _ => None,
    };

    let decision = tokio::task::spawn_blocking(move || {
        let loader = |needs: &ContextNeeds| -> model::Result<LazyResourceContext> {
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
        let mut req = auth::authz::AuthzRequest::new(&action_owned, &resource_owned);
        req.source_ip = source_ip;
        req.secure_transport = secure_transport;
        req.inline_policy_json = inline_policy_owned.as_deref();
        req.session_policy_json = session_policy_owned.as_deref();
        req.tag_loader = Some(&loader as LazyTagLoader<'_>);
        authorizer.authorize(&principal, &req)
    })
    .await
    .map_err(|_| DynamoError::access_denied("authorization worker failed"))?
    .map_err(|e| DynamoError::access_denied(e.to_string()))?;

    if !decision.is_allow() {
        return Err(DynamoError::access_denied(
            "caller policy denies requested table operation",
        ));
    }
    Ok(())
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

fn header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, DynamoError> {
    let mut values = headers.get_all(name).iter();
    let Some(val) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DynamoError::validation("duplicate request header"));
    }
    val.to_str()
        .map(Some)
        .map_err(|_| DynamoError::validation("non-ASCII request header"))
}
