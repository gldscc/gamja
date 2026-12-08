//! Vault-scoped bearer token issuance (with IAM trust-policy evaluation) and
//! interactive OIDC session verification helpers.

use crate::{
    audit::AuditInput,
    authz_bridge::{IamBridge, RoleTrustCheck},
    idp::{
        jwks::{
            self, ClaimsInput, DEFAULT_TOKEN_TTL_SECS, OidcClaims, TOKEN_USE_ACCESS,
            TOKEN_USE_VAULT, VAULT_BEARER_AUDIENCE, build_claims_struct,
        },
        oauth::OidcIdp,
        password_guard::PasswordGuard,
        types::{TokenResponse, UserRecord, UserStatus},
    },
};
use auth::authz::pure_eval::mint_principal;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use model::{Error, Result, time::now_secs};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpRequest, Method, SsrfSafeResolver, TlsMode,
};

/// Maximum age (seconds) for a "recent" interactive session required for sensitive account actions
/// such as initiating or confirming email address changes.
pub const RECENT_SESSION_MAX_AGE_SECS: u64 = 900;

/// Build the federated trust principal used to evaluate a role's IAM trust policy for an OIDC user.
pub(crate) fn build_federated_trust_principal(
    claims: &OidcClaims,
    tags: BTreeMap<String, String>,
    transitive_tag_keys: Vec<String>,
) -> Result<Principal> {
    mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:oidc::{}:sub/{}", claims.tenant, claims.sub),
        namespace: claims.tenant.clone(),
        userid: claims.sub.clone(),
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: Some(claims.iss.clone()),
        sub: Some(claims.sub.clone()),
        aud: vec![claims.aud.clone()],
        tags,
        transitive_tag_keys,
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(claims.exp.max(now_secs() + 1)),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Evaluate the target role's IAM trust policy in `claims.tenant` via `crates/auth`.
pub(crate) fn evaluate_vault_role_trust(
    iam: &IamBridge,
    claims: &OidcClaims,
    role_name: &str,
) -> Result<String> {
    let role_arn = format!("arn:gamja:iam::{}:role/{role_name}", claims.tenant);
    let role = iam
        .get_role_by_arn(&role_arn)?
        .filter(|r| r.enabled && r.namespace == claims.tenant)
        .ok_or(Error::Unauthorized)?;
    let (tags, trans) = extract_aws_tags(claims);
    let trust_principal = build_federated_trust_principal(claims, tags.clone(), trans)?;
    iam.check_role_trust(RoleTrustCheck {
        role: &role,
        trust_principal: &trust_principal,
        action: "sts:AssumeRoleWithWebIdentity",
        role_arn: &role_arn,
        req_tags: &tags,
        external_id: None,
        email_verified: claims.email_verified,
        require_tag_session: false,
    })?;
    Ok(role_arn)
}

pub(crate) fn extract_aws_tags(claims: &OidcClaims) -> (BTreeMap<String, String>, Vec<String>) {
    let mut tags = BTreeMap::new();
    let mut trans = Vec::new();
    if let Some(aws_tags) = &claims.aws_tags {
        for (k, vals) in &aws_tags.principal_tags {
            if let Some(first) = vals.first() {
                tags.insert(k.clone(), first.clone());
            }
        }
        trans = aws_tags.transitive_tag_keys.clone();
    }
    (tags, trans)
}

impl OidcIdp {
    /// Exchange a verified OIDC access token for a Vault-scoped bearer token bound to `role_name`,
    /// gated fail-closed by `crates/auth` IAM role trust-policy evaluation.
    pub fn mint_vault_role_token(
        &self,
        iam: &IamBridge,
        subject_token: &str,
        role_name: &str,
        scope: &str,
    ) -> Result<TokenResponse> {
        if role_name.is_empty() {
            return Err(Error::InvalidArgument("missing role".into()));
        }
        let claims = self.verify_access_token(subject_token)?;
        let user = self
            .dir
            .get_user(&claims.tenant, &claims.sub)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        let _role_arn = evaluate_vault_role_trust(iam, &claims, role_name)?;

        let (groups, mut tags) = self
            .dir
            .effective_groups_and_tags(&claims.tenant, &user.user_id)?;
        for (k, v) in &user.principal_tags {
            tags.insert(k.clone(), v.clone());
        }
        let vault_claims = build_claims_struct(&ClaimsInput {
            issuer: &self.issuer,
            tenant: &claims.tenant,
            sub: &user.user_id,
            aud: VAULT_BEARER_AUDIENCE,
            token_use: TOKEN_USE_VAULT,
            vault_role: Some(role_name.to_owned()),
            email: Some(user.email.clone()),
            email_verified: Some(user.email_verified),
            groups,
            scope: Some(scope.to_owned()),
            nonce: None,
            tags: &tags,
            transitive_tag_keys: &user.transitive_tag_keys,
        })?;
        let access_token = jwks::sign_jwt(&self.store, &self.keys, &vault_claims)?;
        self.audit.record(AuditInput {
            tenant: &claims.tenant,
            actor: &user.user_id,
            action: "vault:MintRoleToken",
            target: role_name,
            outcome: "ok",
        })?;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: DEFAULT_TOKEN_TTL_SECS,
            id_token: None,
            refresh_token: None,
            scope: Some(scope.to_owned()),
            issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_owned()),
        })
    }

    /// Verify a Vault-scoped bearer token (`aud == gamja-id-vault`, `token_use == "vault"`).
    pub fn verify_vault_bearer_token(&self, token: &str) -> Result<OidcClaims> {
        jwks::verify_vault_bearer_token(&self.store, &self.issuer, token)
    }

    /// Verify an authenticated interactive user session token (rejecting `client_credentials`
    /// machine tokens, Vault role tokens, suspended users, and stale sessions when `max_age_secs`
    /// is specified).
    pub fn verify_interactive_session_token(
        &self,
        token: &str,
        max_age_secs: Option<u64>,
    ) -> Result<OidcClaims> {
        let claims = self.verify_access_token(token)?;
        if claims.sub.starts_with("spiffe://gamja.local/client/") {
            return Err(Error::Unauthorized);
        }
        if let Some(ref tu) = claims.token_use
            && tu != TOKEN_USE_ACCESS
        {
            return Err(Error::Unauthorized);
        }
        if let Some(max_age) = max_age_secs {
            let now = now_secs();
            if claims.iat > now.saturating_add(60) || now.saturating_sub(claims.iat) > max_age {
                return Err(Error::Unauthorized);
            }
        }
        let user = self
            .dir
            .get_user(&claims.tenant, &claims.sub)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        Ok(claims)
    }

    /// Async `client_credentials` grant isolating Argon2id verification on [`PasswordGuard`].
    pub async fn client_credentials_async(
        &self,
        guard: &PasswordGuard,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        scope: &str,
        source_ip: Option<IpAddr>,
    ) -> Result<TokenResponse> {
        let client = self
            .dir
            .get_client(tenant, client_id)?
            .filter(|c| c.enabled && c.confidential)
            .ok_or(Error::Unauthorized)?;
        let hash = client
            .client_secret_hash
            .clone()
            .ok_or(Error::Unauthorized)?;
        let key = format!("client:{tenant}:{client_id}");
        if !guard
            .verify_password(&key, source_ip, hash, client_secret.to_owned())
            .await?
        {
            return Err(Error::Unauthorized);
        }
        self.mint_client_credentials_token(tenant, client_id, &client, scope)
    }

    /// Suspend user and dispatch outbound SCIM/revocation webhook if configured.
    pub async fn suspend_user_and_notify(
        &self,
        tenant: &str,
        user_id: &str,
        webhook_url: Option<&str>,
    ) -> Result<UserRecord> {
        let user = self
            .dir
            .set_user_status(tenant, user_id, UserStatus::Suspended)?;
        self.audit.record(AuditInput {
            tenant,
            actor: "admin",
            action: "idp:SuspendUser",
            target: user_id,
            outcome: "ok",
        })?;
        if let Some(url) = webhook_url {
            contracts::ssrf::validate_external_url(url, self.allow_loopback_webhooks)?;
            let client = HttpClient::new(HttpClientConfig {
                https_only: !self.allow_loopback_webhooks,
                tls: TlsMode::WebPki,
                connect_timeout: Duration::from_secs(3),
                request_timeout: Duration::from_secs(5),
                max_response_bytes: 64 * 1024,
                resolver: Some(Arc::new(SsrfSafeResolver::new(
                    self.allow_loopback_webhooks,
                ))),
                ..HttpClientConfig::default()
            })?;
            let body = serde_json::to_vec(&serde_json::json!({
                "event": "user.suspended",
                "tenant": tenant,
                "user_id": user_id,
                "active": false,
            }))
            .map_err(Error::backend)?;
            let req = HttpRequest::new(Method::POST, url.to_owned())
                .header("content-type", "application/json")?
                .body(body);
            let _ = client.send(req).await;
        }
        Ok(user)
    }
}
