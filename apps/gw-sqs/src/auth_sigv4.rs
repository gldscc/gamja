//! AWS SigV4 verification (service `"sqs"`) and `auth::authz::Authorizer` + queue resource
//! policy enforcement for `gamja-gw-sqs`.

#[cfg(test)]
pub use auth::sigv4::SigV4Credentials;
pub use auth::sigv4::SigV4Request;

use auth::{
    authz::{Authorizer, AuthzRequest},
    sigv4::{SigV4Error, SigV4ErrorKind},
};
use contracts::{authz::Principal, sqs::SqsError};
use gateway_kit::security::SecuritySyncTracker;
use http::HeaderMap;
use model::{crypto::ct_eq, time::now_ms};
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

/// SigV4 verifier & IAM Authorizer wrapper for `gamja-gw-sqs`.
pub struct SigV4Verifier {
    sigv4: auth::sigv4::SigV4Verifier,
    region: String,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        let region = region.into();
        let sigv4 =
            auth::sigv4::SigV4Verifier::new(region.clone(), ALLOWED_SERVICES, max_clock_skew_secs);
        Ok(Self {
            sigv4,
            region,
            authority,
            sync_tracker: None,
        })
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub async fn verify_and_authorize(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        is_write: bool,
        ctx: SqsAuthContext,
    ) -> Result<AuthIdentity, SqsError> {
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(SqsError::access_denied(
                "security state synchronization is stale",
            ));
        }

        if !request.headers.contains_key(http::header::AUTHORIZATION) {
            let Some(authority) = &self.authority else {
                return Err(SqsError::access_denied("missing authorization header"));
            };
            let anon_ns = ctx
                .resource_policy_namespace
                .clone()
                .unwrap_or_else(|| "root".to_owned());
            authorize_via_authorizer(
                Arc::clone(authority.authorizer()),
                Principal::anonymous(),
                action,
                (None, None),
                ctx,
            )
            .await?;
            return Ok(AuthIdentity {
                access_key: String::new(),
                principal: "anonymous".to_owned(),
                namespace: anon_ns,
            });
        }

        let now_secs = model::time::now_secs();
        let validated = self
            .sigv4
            .parse_and_validate_at(request, now_secs)
            .map_err(map_sigv4_error)?;

        let supplied_token = header_str(request.headers, contracts::headers::amz::SECURITY_TOKEN)?;
        let access_key = validated.access_key();

        let Some(authority) = &self.authority else {
            return Err(SqsError::access_denied("unknown AWS access key"));
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| SqsError::access_denied(e.to_string()))?
            .ok_or_else(|| SqsError::access_denied("invalid or expired AWS access key"))?;

        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(SqsError::access_denied("security token expired"));
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(supplied)) if ct_eq(expected.as_bytes(), supplied.as_bytes()) => {
            }
            (None, None) => {}
            _ => {
                return Err(SqsError::access_denied("invalid security token"));
            }
        }
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(map_sigv4_error)?;

        if authority.is_quarantined(access_key) && (is_write || authority.quarantine_blocks_reads())
        {
            return Err(SqsError::access_denied(contracts::QUARANTINED_MSG));
        }

        let namespace = session
            .authz_principal()
            .map_or_else(|| "root".to_owned(), |p| p.namespace().to_owned());
        if let Some(principal) = session.authz_principal().cloned() {
            authorize_via_authorizer(
                Arc::clone(authority.authorizer()),
                principal,
                action,
                (session.inline_policy_json(), session.session_policy_json()),
                ctx,
            )
            .await?;
        } else {
            let allowed = session
                .allows(action, &ctx.resource_arn)
                .map_err(|e| SqsError::access_denied(e.to_string()))?;
            if !allowed {
                return Err(SqsError::access_denied(
                    "caller policy denies requested SQS operation",
                ));
            }
        }

        Ok(AuthIdentity {
            access_key: access_key.to_owned(),
            principal: session.credential.principal,
            namespace,
        })
    }
}

async fn authorize_via_authorizer(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    action: &str,
    policies: (Option<&str>, Option<&str>),
    ctx: SqsAuthContext,
) -> Result<(), SqsError> {
    let action_owned = action.to_owned();
    let inline_owned = policies.0.map(str::to_owned);
    let session_owned = policies.1.map(str::to_owned);

    let decision = tokio::task::spawn_blocking(move || {
        let mut req = AuthzRequest::new(&action_owned, &ctx.resource_arn);
        req.source_ip = ctx.source_ip;
        req.secure_transport = ctx.secure_transport;
        req.inline_policy_json = inline_owned.as_deref();
        req.session_policy_json = session_owned.as_deref();
        req.resource_policy_json = ctx.resource_policy_json.as_deref();
        req.resource_policy_namespace = ctx.resource_policy_namespace.as_deref();
        authorizer.authorize(&principal, &req)
    })
    .await
    .map_err(|_| SqsError::access_denied("authorization worker failed"))?
    .map_err(|e| SqsError::access_denied(e.to_string()))?;

    if !decision.is_allow() {
        return Err(SqsError::access_denied(
            "caller policy denies requested SQS operation",
        ));
    }
    Ok(())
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

fn header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, SqsError> {
    let mut values = headers.get_all(name).iter();
    let Some(val) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SqsError::invalid_param("duplicate request header"));
    }
    val.to_str()
        .map(Some)
        .map_err(|_| SqsError::invalid_param("non-ASCII request header"))
}
