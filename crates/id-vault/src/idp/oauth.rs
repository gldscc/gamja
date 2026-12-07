//! OIDC 1.0 / OAuth 2.1 engine: PKCE (S256), Device Code (RFC 8628),
//! Client Credentials, Token Exchange (RFC 8693), and Refresh family replay kill.

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::VaultAuthz,
    crypto::KeyHierarchy,
    idp::{
        crypto_auth::verify_password,
        device,
        directory::DirectoryService,
        domain::is_email_allowed,
        jwks::{self, ClaimsInput, DEFAULT_TOKEN_TTL_SECS, OidcClaims, build_claims_struct},
        simulate,
        types::{
            DeviceAuthReply, SimulateTokenReq, SimulateTokenResp, TokenResponse, UserRecord,
            UserStatus,
        },
    },
    tables::{VaultStore, set_ttl},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::AttributeValue;
use model::{Error, Result, crypto::ct_eq, time::now_secs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode};
use zeroize::Zeroizing;

const PK_AUTHCODE_PREFIX: &str = "OIDC#CODE#";
const PK_REFRESH_PREFIX: &str = "OIDC#REFRESH#";
const PK_FAMILY_REVOKED_PREFIX: &str = "OIDC#FAM_REVOKED#";
const SK_META: &str = "META";
const REFRESH_TTL_SECS: u64 = 30 * 86_400;

#[derive(Clone, Serialize, Deserialize)]
struct StoredAuthCode {
    tenant: String,
    client_id: String,
    user_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    nonce: Option<String>,
    session_tags: BTreeMap<String, String>,
    expires_at_sec: u64,
    used: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredRefreshToken {
    tenant: String,
    family_id: String,
    client_id: String,
    user_id: String,
    scope: String,
    session_tags: BTreeMap<String, String>,
    used: bool,
    expires_at_sec: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IssueAuthCodeReq {
    pub tenant: String,
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub session_tags: BTreeMap<String, String>,
}

fn default_scope() -> String {
    "openid profile email".to_owned()
}

struct MintUserReq<'a> {
    tenant: &'a str,
    user_id: &'a str,
    client_id: &'a str,
    scope: &'a str,
    nonce: Option<String>,
    session_tags: &'a BTreeMap<String, String>,
    existing_family: Option<String>,
}

#[derive(Clone)]
pub struct OidcIdp {
    pub issuer: String,
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub dir: DirectoryService,
    pub audit: Arc<AuditLog>,
    pub allow_loopback_webhooks: bool,
}

impl OidcIdp {
    pub fn new(
        issuer: String,
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        dir: DirectoryService,
        audit: Arc<AuditLog>,
    ) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            store,
            keys,
            dir,
            audit,
            allow_loopback_webhooks: false,
        }
    }

    pub fn discovery_document(&self) -> serde_json::Value {
        serde_json::json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/oauth2/authorize", self.issuer),
            "token_endpoint": format!("{}/oauth2/token", self.issuer),
            "device_authorization_endpoint": format!("{}/oauth2/device_authorization", self.issuer),
            "userinfo_endpoint": format!("{}/oauth2/userinfo", self.issuer),
            "jwks_uri": format!("{}/.well-known/jwks.json", self.issuer),
            "response_types_supported": ["code"],
            "grant_types_supported": [
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:device_code",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "subject_types_supported": ["public"],
            "scopes_supported": ["openid", "profile", "email", "groups"],
        })
    }

    pub fn ensure_signing_key(&self) -> Result<(String, Zeroizing<Vec<u8>>)> {
        jwks::ensure_signing_key(&self.store, &self.keys)
    }

    pub fn rotate_signing_key(&self) -> Result<(String, Zeroizing<Vec<u8>>)> {
        jwks::rotate_signing_key(&self.store, &self.keys)
    }

    pub fn jwks_document(&self) -> Result<serde_json::Value> {
        jwks::jwks_document(&self.store, &self.keys)
    }

    /// Create an OAuth 2.1 Authorization Code with mandatory PKCE `S256`.
    pub fn issue_auth_code(&self, req: &IssueAuthCodeReq) -> Result<String> {
        if req.code_challenge_method != "S256" || req.code_challenge.len() < 43 {
            return Err(Error::InvalidArgument(
                "OAuth 2.1 requires PKCE code_challenge_method=S256".into(),
            ));
        }
        let client = self
            .dir
            .get_client(&req.tenant, &req.client_id)?
            .filter(|c| c.enabled)
            .ok_or(Error::Unauthorized)?;
        if !client.redirect_uris.iter().any(|u| u == &req.redirect_uri) {
            return Err(Error::InvalidArgument("redirect_uri not registered".into()));
        }
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let code = URL_SAFE_NO_PAD.encode(raw);
        let exp = now_secs().saturating_add(300);
        let rec = StoredAuthCode {
            tenant: req.tenant.clone(),
            client_id: req.client_id.clone(),
            user_id: req.user_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            scope: req.scope.clone(),
            code_challenge: req.code_challenge.clone(),
            nonce: req.nonce.clone(),
            session_tags: req.session_tags.clone(),
            expires_at_sec: exp,
            used: false,
        };
        let pk = format!("{PK_AUTHCODE_PREFIX}{code}");
        self.store
            .put_json(self.store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
                set_ttl(item, Some(exp));
            })?;
        Ok(code)
    }

    /// RFC 8628 Device Authorization initiation.
    pub fn start_device_authorization(
        &self,
        tenant: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceAuthReply> {
        device::start_device_authorization(
            &self.store,
            &self.dir,
            &self.issuer,
            tenant,
            client_id,
            scope,
        )
    }

    pub fn approve_device_code(
        &self,
        device_code: &str,
        user_id: &str,
        approve: bool,
    ) -> Result<()> {
        device::approve_device_code(&self.store, device_code, user_id, approve)
    }

    pub fn exchange_auth_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse> {
        let pk = format!("{PK_AUTHCODE_PREFIX}{code}");
        let mut rec: StoredAuthCode = self
            .store
            .get_json(self.store.ids.idp_tokens, &pk, SK_META)?
            .ok_or(Error::Unauthorized)?;
        if rec.used
            || rec.expires_at_sec <= now_secs()
            || rec.client_id != client_id
            || rec.redirect_uri != redirect_uri
        {
            return Err(Error::Unauthorized);
        }
        let digest = Sha256::digest(code_verifier.as_bytes());
        let computed = URL_SAFE_NO_PAD.encode(digest);
        if !ct_eq(computed.as_bytes(), rec.code_challenge.as_bytes()) {
            return Err(Error::Unauthorized);
        }
        rec.used = true;
        let exp = Some(rec.expires_at_sec);
        self.store
            .put_json(self.store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
                set_ttl(item, exp);
            })?;
        self.mint_user_tokens(&MintUserReq {
            tenant: &rec.tenant,
            user_id: &rec.user_id,
            client_id: &rec.client_id,
            scope: &rec.scope,
            nonce: rec.nonce,
            session_tags: &rec.session_tags,
            existing_family: None,
        })
    }

    pub fn exchange_device_code(
        &self,
        device_code: &str,
        client_id: &str,
    ) -> Result<TokenResponse> {
        let (tenant, user_id, scope) =
            device::consume_device_code(&self.store, device_code, client_id)?;
        self.mint_user_tokens(&MintUserReq {
            tenant: &tenant,
            user_id: &user_id,
            client_id,
            scope: &scope,
            nonce: None,
            session_tags: &BTreeMap::new(),
            existing_family: None,
        })
    }

    pub fn client_credentials(
        &self,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        scope: &str,
    ) -> Result<TokenResponse> {
        let client = self
            .dir
            .get_client(tenant, client_id)?
            .filter(|c| c.enabled && c.confidential)
            .ok_or(Error::Unauthorized)?;
        let hash = client
            .client_secret_hash
            .as_deref()
            .ok_or(Error::Unauthorized)?;
        if !verify_password(hash, client_secret) {
            return Err(Error::Unauthorized);
        }
        let claims = build_claims_struct(&ClaimsInput {
            issuer: &self.issuer,
            tenant,
            sub: &format!("spiffe://gamja.local/client/{client_id}"),
            aud: client_id,
            email: None,
            email_verified: None,
            groups: Vec::new(),
            scope: Some(scope.to_owned()),
            nonce: None,
            tags: &client.principal_tags,
            transitive_tag_keys: &client.transitive_tag_keys,
        })?;
        let jwt = jwks::sign_jwt(&self.store, &self.keys, &claims)?;
        self.audit.record(AuditInput {
            tenant,
            actor: client_id,
            action: "oidc:ClientCredentials",
            target: client_id,
            outcome: "ok",
        })?;
        Ok(TokenResponse {
            access_token: jwt,
            token_type: "Bearer".to_owned(),
            expires_in: DEFAULT_TOKEN_TTL_SECS,
            id_token: None,
            refresh_token: None,
            scope: Some(scope.to_owned()),
            issued_token_type: None,
        })
    }

    /// Refresh token rotation with instant family kill on replay (`gsi_family_id`).
    pub fn refresh_token(&self, refresh_token: &str, client_id: &str) -> Result<TokenResponse> {
        let pk = format!("{PK_REFRESH_PREFIX}{refresh_token}");
        let mut rec: StoredRefreshToken = self
            .store
            .get_json(self.store.ids.idp_tokens, &pk, SK_META)?
            .ok_or(Error::Unauthorized)?;
        if rec.client_id != client_id || rec.expires_at_sec <= now_secs() {
            return Err(Error::Unauthorized);
        }
        let fam_rev_pk = format!("{PK_FAMILY_REVOKED_PREFIX}{}", rec.family_id);
        if self
            .store
            .get_item(self.store.ids.idp_tokens, &fam_rev_pk, SK_META)?
            .is_some()
        {
            return Err(Error::Unauthorized);
        }
        if rec.used {
            self.kill_refresh_family(&rec.family_id)?;
            let _ = self.audit.record(AuditInput {
                tenant: &rec.tenant,
                actor: &rec.user_id,
                action: "oidc:RefreshReplayKilledFamily",
                target: &rec.family_id,
                outcome: "denied",
            });
            return Err(Error::Unauthorized);
        }
        rec.used = true;
        let exp = Some(rec.expires_at_sec);
        let fid = rec.family_id.clone();
        self.store
            .put_json(self.store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
                set_ttl(item, exp);
                item.insert("gsi_family_id_pk".to_owned(), AttributeValue::S(fid));
            })?;
        self.mint_user_tokens(&MintUserReq {
            tenant: &rec.tenant,
            user_id: &rec.user_id,
            client_id: &rec.client_id,
            scope: &rec.scope,
            nonce: None,
            session_tags: &rec.session_tags,
            existing_family: Some(rec.family_id),
        })
    }

    fn kill_refresh_family(&self, family_id: &str) -> Result<()> {
        let fam_rev_pk = format!("{PK_FAMILY_REVOKED_PREFIX}{family_id}");
        let exp = now_secs().saturating_add(REFRESH_TTL_SECS);
        self.store.put_json(
            self.store.ids.idp_tokens,
            &fam_rev_pk,
            SK_META,
            &serde_json::json!({"revoked": true}),
            |item| set_ttl(item, Some(exp)),
        )?;
        let family_items = self.store.query_gsi(
            self.store.ids.idp_tokens,
            "gsi_family_id",
            "gsi_family_id_pk",
            family_id,
            1024,
        )?;
        for item in family_items {
            if let Some(AttributeValue::S(pk)) = item.get("pk") {
                let _ = self
                    .store
                    .delete_item(self.store.ids.idp_tokens, pk, SK_META);
            }
        }
        Ok(())
    }

    /// RFC 8693 Token Exchange (`subject_token` -> new scoped token).
    pub fn token_exchange(
        &self,
        subject_token: &str,
        audience: &str,
        scope: &str,
    ) -> Result<TokenResponse> {
        let claims = self.verify_access_token(subject_token)?;
        let user = self
            .dir
            .get_user(&claims.tenant, &claims.sub)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        let mut resp = self.mint_user_tokens(&MintUserReq {
            tenant: &claims.tenant,
            user_id: &user.user_id,
            client_id: audience,
            scope,
            nonce: None,
            session_tags: &BTreeMap::new(),
            existing_family: None,
        })?;
        resp.issued_token_type = Some("urn:ietf:params:oauth:token-type:access_token".to_owned());
        Ok(resp)
    }

    pub fn verify_access_token(&self, token: &str) -> Result<OidcClaims> {
        jwks::verify_access_token(&self.store, &self.issuer, token)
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
                resolver: None,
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

    pub fn simulate_token(
        &self,
        authz: &VaultAuthz,
        req: &SimulateTokenReq,
    ) -> Result<SimulateTokenResp> {
        simulate::simulate_token(self, authz, req)
    }

    fn mint_user_tokens(&self, req: &MintUserReq<'_>) -> Result<TokenResponse> {
        let user = self
            .dir
            .get_user(req.tenant, req.user_id)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        let tenant_rec = self.dir.get_or_default_tenant(req.tenant)?;
        if !is_email_allowed(&user.email, &tenant_rec.email_policy.allowed_email_domains)? {
            return Err(Error::Unauthorized);
        }

        let (groups, mut tags) = self
            .dir
            .effective_groups_and_tags(req.tenant, req.user_id)?;
        for (k, v) in &user.principal_tags {
            tags.insert(k.clone(), v.clone());
        }
        for (k, v) in req.session_tags {
            tags.insert(k.clone(), v.clone());
        }
        let claims = build_claims_struct(&ClaimsInput {
            issuer: &self.issuer,
            tenant: req.tenant,
            sub: &user.user_id,
            aud: req.client_id,
            email: Some(user.email.clone()),
            email_verified: Some(user.email_verified),
            groups,
            scope: Some(req.scope.to_owned()),
            nonce: req.nonce.clone(),
            tags: &tags,
            transitive_tag_keys: &user.transitive_tag_keys,
        })?;
        let access_token = jwks::sign_jwt(&self.store, &self.keys, &claims)?;

        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let refresh = URL_SAFE_NO_PAD.encode(&raw[..24]);
        let family_id = req
            .existing_family
            .clone()
            .unwrap_or_else(|| model::hex::encode(&raw[24..]));
        let exp = now_secs().saturating_add(REFRESH_TTL_SECS);
        let rrec = StoredRefreshToken {
            tenant: req.tenant.to_owned(),
            family_id: family_id.clone(),
            client_id: req.client_id.to_owned(),
            user_id: req.user_id.to_owned(),
            scope: req.scope.to_owned(),
            session_tags: req.session_tags.clone(),
            used: false,
            expires_at_sec: exp,
        };
        let rpk = format!("{PK_REFRESH_PREFIX}{refresh}");
        self.store
            .put_json(self.store.ids.idp_tokens, &rpk, SK_META, &rrec, |item| {
                set_ttl(item, Some(exp));
                item.insert("gsi_family_id_pk".to_owned(), AttributeValue::S(family_id));
            })?;

        self.audit.record(AuditInput {
            tenant: req.tenant,
            actor: req.user_id,
            action: "oidc:MintToken",
            target: req.client_id,
            outcome: "ok",
        })?;

        Ok(TokenResponse {
            access_token: access_token.clone(),
            token_type: "Bearer".to_owned(),
            expires_in: DEFAULT_TOKEN_TTL_SECS,
            id_token: Some(access_token),
            refresh_token: Some(refresh),
            scope: Some(req.scope.to_owned()),
            issued_token_type: None,
        })
    }
}
