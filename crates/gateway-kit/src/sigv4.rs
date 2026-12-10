//! Unified stateless-gateway AWS SigV4 + IAM `Authorizer` + fail-closed staleness &
//! quarantine SSOT (`gw-table`, `gw-sqs`, `gw-rdb` `:8086`, `gw-s3`).

use crate::security::SecuritySyncTracker;
use auth::{
    authz::{Authorizer, AuthzRequest, LazyResourceContext, LazyTagLoader},
    http::front_door::{FrontDoorTransport, TrustedProxy},
    sigv4::{SigV4Error, SigV4Request},
    sts::{SigV4SessionError, SigningSession},
};
use contracts::{
    QuarantineSet,
    authz::{ContextNeeds, Decision, DenyReason, Principal},
};
use http::HeaderMap;
use model::{crypto::ct_eq, time::now_ms};
use std::{net::IpAddr, sync::Arc};

/// Typed failure returned by [`GatewaySigV4Authorizer`] so each protocol gateway maps exact
/// AWS wire errors (`DynamoError`, `SqsError`, `DataApiError`, `S3Error`) without duplicating
/// SigV4, staleness, quarantine, or IAM policy evaluation pipelines.
#[derive(Debug)]
pub enum GatewaySigV4Error {
    StaleSecuritySync,
    NoAuthority,
    SigV4(SigV4Error),
    InvalidHeader(&'static str),
    UnknownAccessKey,
    TokenExpired,
    InvalidSecurityToken,
    Quarantined,
    AccessDenied(String),
    Backend(String),
}

/// Verified SigV4 caller session ready for one or more IAM `Authorizer` checks.
pub struct VerifiedSigV4Session {
    pub access_key: String,
    pub session: SigningSession,
    authority: Arc<auth::Authority>,
}

impl VerifiedSigV4Session {
    /// Authenticated principal display identifier (e.g. `static:AKIA...` or assumed role ARN).
    pub fn principal_name(&self) -> &str {
        &self.session.credential.principal
    }

    /// IAM namespace for this session (`"root"` when unassociated with a structured principal).
    pub fn namespace(&self) -> &str {
        self.session
            .authz_principal()
            .map_or("root", Principal::namespace)
    }

    /// Shared authorization store backing this verified session.
    pub fn authz_store(&self) -> Arc<auth::authz::AuthzStore> {
        Arc::clone(self.authority.authz_store())
    }

    /// Resolve an S3 bucket's persistent owning namespace from `AuthzStore` (`None` if no
    /// persistent ownership record exists, so callers fail closed).
    pub async fn bucket_owner_namespace(
        &self,
        bucket: &str,
    ) -> Result<Option<String>, GatewaySigV4Error> {
        let store = self.authz_store();
        let bucket = bucket.to_owned();
        let record = tokio::task::spawn_blocking(move || store.get_bucket_owner(&bucket))
            .await
            .map_err(|_| {
                GatewaySigV4Error::Backend("bucket namespace lookup worker failed".into())
            })?
            .map_err(|e| GatewaySigV4Error::Backend(e.to_string()))?;
        Ok(record.map(|r| r.owner_namespace))
    }
}

/// Owned per-request IAM authorization context for [`GatewaySigV4Authorizer::authorize_session`]
/// and [`GatewaySigV4Authorizer::authorize_anonymous`].
#[derive(Clone, Debug, Default)]
pub struct SigV4AuthzInput {
    pub action: String,
    pub resource_arn: String,
    /// Service principal supplied by the gateway when authorizing role delegation.
    pub passed_to_service: Option<String>,
    pub source_arn: Option<String>,
    pub source_account: Option<String>,
    pub resource_policy_json: Option<String>,
    pub resource_policy_namespace: Option<String>,
    pub transport: FrontDoorTransport,
    pub deny_message: &'static str,
}

/// Quarantine evaluation mode for [`GatewaySigV4Authorizer::verify_session_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineMode {
    /// Block writes unconditionally and reads only when `authority.quarantine_blocks_reads()`.
    WriteOrConfiguredReads { is_write: bool },
    /// Block both reads and writes unconditionally when the access key is quarantined.
    AlwaysBlock,
}

/// Single canonical SigV4 + IAM Authorizer + TrustedProxy verifier shared across gateways.
#[derive(Clone)]
pub struct GatewaySigV4Authorizer {
    region: String,
    allowed_services: &'static [&'static str],
    max_clock_skew_secs: u64,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
    trusted_proxy: TrustedProxy,
}

impl GatewaySigV4Authorizer {
    pub fn new(
        region: impl Into<String>,
        allowed_services: &'static [&'static str],
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        let trusted_proxy = authority
            .as_deref()
            .map_or_else(TrustedProxy::default, auth::Authority::trusted_proxy);
        Self {
            region: region.into(),
            allowed_services,
            max_clock_skew_secs,
            authority,
            sync_tracker: None,
            trusted_proxy,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    pub fn with_trusted_proxy(mut self, proxy: TrustedProxy) -> Self {
        self.trusted_proxy = proxy;
        self
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn trusted_proxy(&self) -> &TrustedProxy {
        &self.trusted_proxy
    }

    /// Resolve effective `aws:SourceIp` and `aws:SecureTransport` from peer IP + headers.
    pub fn resolve_transport(
        &self,
        peer: Option<IpAddr>,
        headers: &HeaderMap,
        direct_tls: bool,
    ) -> FrontDoorTransport {
        self.trusted_proxy
            .resolve_transport(peer, headers, direct_tls)
    }

    /// Resolve `aws:SourceIp` and `aws:SecureTransport` on an edge-fronted cluster mTLS
    /// listener: forwarded headers are trusted only from a verified `PeerRole::Edge` principal
    /// (see [`TrustedProxy::resolve_edge_transport`]); configured proxy IPs/CIDRs are ignored.
    #[cfg(feature = "http-mtls")]
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&pki::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> FrontDoorTransport {
        TrustedProxy::resolve_edge_transport(peer, principal, headers)
    }

    /// Check fail-closed security sync staleness gate.
    pub fn check_sync_freshness(&self) -> Result<(), GatewaySigV4Error> {
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(GatewaySigV4Error::StaleSecuritySync);
        }
        Ok(())
    }

    /// Check that a SigV4 Authorization header names an active credential before reading a body.
    /// The caller must still verify the full request signature.
    pub async fn has_active_credential(&self, headers: &http::HeaderMap) -> model::Result<bool> {
        let Ok(Some(access)) = auth::sigv4::authorization_access_key(headers) else {
            return Ok(false);
        };
        let Some(authority) = &self.authority else {
            return Ok(false);
        };
        Ok(authority.signing_session(access).await?.is_some())
    }

    /// Returns `true` when the request carries internal service-invocation headers and an
    /// authority is configured to verify them.
    pub fn has_service_invocation_headers(&self, headers: &http::HeaderMap) -> bool {
        self.authority.is_some() && auth::authz::has_service_invocation_headers(headers)
    }

    /// Verify signed internal service-invocation headers (e.g., `gw-s3` -> `gw-function`).
    pub fn verify_service_invocation_at(
        &self,
        method: &str,
        path: &str,
        invocation_type: &str,
        headers: &http::HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Result<auth::authz::VerifiedServiceInvocation, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        auth::authz::verify_service_invocation_headers(
            authority,
            method,
            path,
            invocation_type,
            headers,
            body,
            now_secs,
        )
        .map_err(|e| GatewaySigV4Error::AccessDenied(e.to_string()))
    }

    /// Authorize a pre-verified [`Principal`] (such as an authenticated service principal)
    /// against `input` (including `resource_policy_json`, `source_arn`, and `source_account`).
    pub async fn authorize_principal(
        &self,
        principal: Principal,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        run_authorizer_blocking(
            Arc::clone(authority.authorizer()),
            principal,
            (input, &[]),
            (None, None),
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
        )
        .await
    }

    /// Verify SigV4 request signature, session token, expiry, staleness, and quarantine at `now_secs`.
    pub async fn verify_session_at(
        &self,
        request: SigV4Request<'_>,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            // Still validate SigV4 syntax/signature framing before reporting unknown key,
            // matching AWS DynamoDB/SQS/RDS error semantics.
            let verifier = auth::sigv4::SigV4Verifier::new(
                self.region.clone(),
                self.allowed_services,
                self.max_clock_skew_secs,
            );
            let _ = verifier
                .parse_and_validate_at(request, now_secs)
                .map_err(GatewaySigV4Error::SigV4)?;
            return Err(GatewaySigV4Error::NoAuthority);
        };
        let (access_key, session) = authority
            .verify_sigv4_session_detailed(
                request,
                &self.region,
                self.allowed_services,
                self.max_clock_skew_secs,
                now_secs,
            )
            .await
            .map_err(map_session_err)?;

        let blocked_by_quarantine = match quarantine_mode {
            QuarantineMode::AlwaysBlock => authority.is_quarantined(&access_key),
            QuarantineMode::WriteOrConfiguredReads { is_write } => {
                is_session_quarantined(authority, None, "", &access_key, is_write)
            }
        };
        if blocked_by_quarantine {
            return Err(GatewaySigV4Error::Quarantined);
        }
        Ok(VerifiedSigV4Session {
            access_key,
            session,
            authority: Arc::clone(authority),
        })
    }

    /// Re-validate the live signing session behind a gateway-minted bearer token that was
    /// bound to an earlier verified SigV4 request (e.g. ECR `GetAuthorizationToken`).
    ///
    /// One canonical order, mirroring a signed request: staleness, live session lookup
    /// (revocation/deletion), then `token_binding` (the caller's MAC + session-binding proof
    /// against the live secret), and only after the token is authenticated the session expiry
    /// and quarantine checks. A forged token therefore never observes expiry or quarantine
    /// state: it fails with [`GatewaySigV4Error::InvalidSecurityToken`].
    pub async fn resume_session_at(
        &self,
        access_key: &str,
        token_binding: impl FnOnce(&SigningSession) -> bool,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| GatewaySigV4Error::Backend(e.to_string()))?
            .ok_or(GatewaySigV4Error::UnknownAccessKey)?;
        if !token_binding(&session) {
            return Err(GatewaySigV4Error::InvalidSecurityToken);
        }
        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(GatewaySigV4Error::TokenExpired);
        }
        let principal = session.credential.principal.as_str();
        let blocked = match quarantine_mode {
            QuarantineMode::AlwaysBlock => {
                authority.is_quarantined(access_key) || authority.is_quarantined(principal)
            }
            QuarantineMode::WriteOrConfiguredReads { is_write } => {
                is_session_quarantined(authority, None, principal, access_key, is_write)
            }
        };
        if blocked {
            return Err(GatewaySigV4Error::Quarantined);
        }
        Ok(VerifiedSigV4Session {
            access_key: access_key.to_owned(),
            session,
            authority: Arc::clone(authority),
        })
    }

    /// Authorize an already-verified SigV4 session via `Authorizer::authorize` on `spawn_blocking`.
    pub async fn authorize_session(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.authorize_session_with_loader(
            verified,
            input,
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
        )
        .await
    }

    /// Authorize an already-verified SigV4 session with an optional lazy context loader
    /// (e.g., `dynamodb:LeadingKeys` extraction in `gw-table`).
    pub async fn authorize_session_with_loader<F>(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        tag_loader: Option<F>,
    ) -> Result<(), GatewaySigV4Error>
    where
        F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
    {
        Self::authorize_actions(verified, input, &[], tag_loader).await
    }

    /// Authorize an already-verified SigV4 session for a request that any of several
    /// equivalent IAM actions may grant (`input.action` plus `equivalent_actions`, e.g. the
    /// native `registry:Pull` and its `ecr:BatchGetImage` alias). The request is allowed when
    /// at least one candidate is allowed and no candidate is explicitly denied: an explicit
    /// `Deny` on any candidate (or a principal-wide credential/quarantine/staleness denial)
    /// fails closed even when a sibling candidate is allowed.
    pub async fn authorize_session_any_action(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        equivalent_actions: &'static [&'static str],
    ) -> Result<(), GatewaySigV4Error> {
        Self::authorize_actions(
            verified,
            input,
            equivalent_actions,
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
        )
        .await
    }

    async fn authorize_actions<F>(
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        equivalent_actions: &'static [&'static str],
        tag_loader: Option<F>,
    ) -> Result<(), GatewaySigV4Error>
    where
        F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
    {
        if let Some(principal) = verified.session.authz_principal().cloned() {
            let authorizer = Arc::clone(verified.authority.authorizer());
            let inline = verified.session.inline_policy_json().map(str::to_owned);
            let sess_pol = verified.session.session_policy_json().map(str::to_owned);
            run_authorizer_blocking(
                authorizer,
                principal,
                (input, equivalent_actions),
                (inline, sess_pol),
                tag_loader,
            )
            .await
        } else {
            // Sessions without a structured principal never carry policies, so no candidate
            // can be explicitly denied; the canonical session check decides each candidate.
            for action in
                std::iter::once(input.action.as_str()).chain(equivalent_actions.iter().copied())
            {
                let allowed = verified
                    .session
                    .allows(action, &input.resource_arn)
                    .map_err(|e| GatewaySigV4Error::AccessDenied(e.to_string()))?;
                if allowed {
                    return Ok(());
                }
            }
            Err(GatewaySigV4Error::AccessDenied(
                input.deny_message.to_owned(),
            ))
        }
    }

    /// Authorize an unauthenticated (anonymous) request against a resource policy (e.g. SQS).
    pub async fn authorize_anonymous(
        &self,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::AccessDenied(
                "missing authorization header".to_owned(),
            ));
        };
        run_authorizer_blocking(
            Arc::clone(authority.authorizer()),
            Principal::anonymous(),
            (input, &[]),
            (None, None),
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
        )
        .await
    }
}

/// Constant-time check matching an expected optional session token against a supplied header value.
pub fn verify_session_token(expected: Option<&str>, supplied: Option<&str>) -> bool {
    match (expected, supplied) {
        (Some(exp), Some(sup)) => ct_eq(exp.as_bytes(), sup.as_bytes()),
        (None, None) => true,
        _ => false,
    }
}

/// Shared fail-closed quarantine check across both `auth::Authority` and an optional local
/// `QuarantineSet` (used by `gw-s3`, `gw-table`, `gw-sqs`, `gw-rdb`).
pub fn is_session_quarantined(
    authority: &auth::Authority,
    local_quarantine: Option<&QuarantineSet>,
    principal: &str,
    access_key: &str,
    is_write: bool,
) -> bool {
    let check_local = local_quarantine.is_some_and(|q| is_write || q.block_reads());
    let check_auth = is_write || authority.quarantine_blocks_reads();
    if check_local
        && let Some(q) = local_quarantine
        && ((!principal.is_empty() && q.is_quarantined(principal))
            || (!access_key.is_empty() && q.is_quarantined(access_key)))
    {
        return true;
    }
    check_auth
        && ((!principal.is_empty() && authority.is_quarantined(principal))
            || (!access_key.is_empty() && authority.is_quarantined(access_key)))
}

/// Run a synchronous `Authorizer` closure safely inside either a multi-threaded Tokio runtime
/// (`block_in_place`) or a non-multi-threaded context (used by `gw-s3` credential provider).
pub fn eval_authorizer_in_place<R>(run: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
}

async fn run_authorizer_blocking<F>(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    (input, equivalent_actions): (SigV4AuthzInput, &'static [&'static str]),
    policies: (Option<String>, Option<String>),
    tag_loader: Option<F>,
) -> Result<(), GatewaySigV4Error>
where
    F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
{
    let deny_message = input.deny_message;
    let decision = tokio::task::spawn_blocking(move || {
        let mut decision = Decision::Deny(DenyReason::ImplicitDeny);
        let candidates =
            std::iter::once(input.action.as_str()).chain(equivalent_actions.iter().copied());
        for action in candidates {
            let mut req = AuthzRequest::new(action, &input.resource_arn);
            req.source_ip = input.transport.source_ip;
            req.source_arn = input.source_arn.as_deref();
            req.source_account = input.source_account.as_deref();
            req.secure_transport = input.transport.secure_transport;
            req.passed_to_service = input.passed_to_service.as_deref();
            req.inline_policy_json = policies.0.as_deref();
            req.session_policy_json = policies.1.as_deref();
            req.resource_policy_json = input.resource_policy_json.as_deref();
            req.resource_policy_namespace = input.resource_policy_namespace.as_deref();
            if let Some(loader) = tag_loader.as_ref() {
                req.tag_loader = Some(loader as LazyTagLoader<'_>);
            }
            match authorizer.authorize(&principal, &req)? {
                Decision::Allow => decision = Decision::Allow,
                // Candidate-specific "not granted" outcomes leave sibling candidates in play.
                Decision::Deny(
                    DenyReason::ImplicitDeny
                    | DenyReason::AuthoringBoundary
                    | DenyReason::PermissionBoundary
                    | DenyReason::SessionPolicy,
                ) => {}
                // Explicit deny and principal-wide denials are terminal for every candidate.
                denied @ Decision::Deny(
                    DenyReason::ExplicitDeny
                    | DenyReason::Credential
                    | DenyReason::Quarantine
                    | DenyReason::Staleness,
                ) => return Ok(denied),
            }
        }
        Ok::<_, model::Error>(decision)
    })
    .await
    .map_err(|_| GatewaySigV4Error::AccessDenied("authorization worker failed".to_owned()))?
    .map_err(|e| GatewaySigV4Error::AccessDenied(e.to_string()))?;

    if !decision.is_allow() {
        return Err(GatewaySigV4Error::AccessDenied(deny_message.to_owned()));
    }
    Ok(())
}

fn map_session_err(err: SigV4SessionError) -> GatewaySigV4Error {
    match err {
        SigV4SessionError::SigV4(e) => GatewaySigV4Error::SigV4(e),
        SigV4SessionError::InvalidHeader(msg) => GatewaySigV4Error::InvalidHeader(msg),
        SigV4SessionError::UnknownAccessKey => GatewaySigV4Error::UnknownAccessKey,
        SigV4SessionError::Expired => GatewaySigV4Error::TokenExpired,
        SigV4SessionError::InvalidSecurityToken => GatewaySigV4Error::InvalidSecurityToken,
        SigV4SessionError::Backend(e) => GatewaySigV4Error::Backend(e.to_string()),
    }
}
