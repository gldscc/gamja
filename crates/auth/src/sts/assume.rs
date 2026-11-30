//! SigV4-authenticated STS `AssumeRole` (with role chaining & trust checks) and `GetCallerIdentity`.

use super::{
    DEFAULT_ACCOUNT_ID, Issued, SigningSession, TemporaryCredentials, validate_session_name,
};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    policy::{Policy, ct_eq, valid_role},
    sigv4::{SigV4Request, SigV4Verifier},
};
use http::HeaderMap;
use model::{Error, Result};

const STS_SIGV4_REGION: &str = "us-east-1";
const STS_SIGV4_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum allowed role-chaining depth (`chain_depth < 2`, yielding at most depth 2).
pub const MAX_ROLE_CHAIN_DEPTH: u8 = 2;

/// Input parameters for SigV4-authenticated `sts:AssumeRole`.
#[derive(Clone, Copy, Debug)]
pub struct AssumeRoleRequest<'a> {
    pub role_arn: &'a str,
    pub role_session_name: &'a str,
    pub duration_seconds: Option<u64>,
    pub policy_json: Option<&'a str>,
    pub external_id: Option<&'a str>,
}

/// Issued credentials and AWS STS assumed-role identifiers returned by `AssumeRole`.
pub struct AssumedRoleCredentials {
    pub credentials: TemporaryCredentials,
    pub assumed_role_id: String,
    pub assumed_role_arn: String,
}

/// Caller metadata returned by `sts:GetCallerIdentity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerIdentity {
    pub account_id: String,
    pub arn: String,
    pub user_id: String,
}

impl Authority {
    /// Authenticate a SigV4 `service="sts"` request, enforce live expiry and quarantine,
    /// and verify `sts:AssumeRole` trust/chaining/policy rules before issuing temporary credentials.
    pub async fn assume_role_sigv4(
        &self,
        request: SigV4Request<'_>,
        params: AssumeRoleRequest<'_>,
    ) -> Result<AssumedRoleCredentials> {
        let _permit = self.enter()?;
        let now = crate::now()?;
        self.assume_role_sigv4_at(request, params, now).await
    }

    pub(crate) async fn assume_role_sigv4_at(
        &self,
        request: SigV4Request<'_>,
        params: AssumeRoleRequest<'_>,
        now_secs: u64,
    ) -> Result<AssumedRoleCredentials> {
        let (caller_access_key, caller) = self
            .authenticate_sts_caller_at(request, "sts:AssumeRole", now_secs)
            .await?;

        if !valid_role(params.role_arn) {
            return Err(Error::InvalidArgument("invalid STS RoleArn"));
        }
        validate_session_name(params.role_session_name)?;

        let max_ttl = self.config.credential_max_ttl.as_secs().min(3600);
        let duration_seconds = params.duration_seconds.unwrap_or(max_ttl);
        if !(900..=3600).contains(&duration_seconds) || duration_seconds > max_ttl {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name",
            ));
        }
        if let Some(policy_json) = params.policy_json {
            Policy::parse_session_policy(policy_json)?;
        }
        if let Some(ext) = params.external_id
            && (ext.is_empty() || ext.len() > 1224 || ext.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid STS ExternalId"));
        }

        if caller.chain_depth >= MAX_ROLE_CHAIN_DEPTH {
            return Err(Error::Unauthorized);
        }
        let next_depth = caller.chain_depth + 1;

        if !caller.allows("sts:AssumeRole", params.role_arn)? {
            return Err(Error::Unauthorized);
        }

        let mapping = self
            .mapping(params.role_arn)
            .await?
            .filter(|m| m.enabled)
            .ok_or(Error::Unauthorized)?;

        let caller_arn = caller.caller_arn();
        let caller_account_root = (!caller.account_id.is_empty())
            .then(|| format!("arn:aws:iam::{}:root", caller.account_id));
        let mut caller_principals = vec![
            caller.credential.principal.clone(),
            caller_arn,
            caller_access_key,
        ];
        if !caller.role_arn.is_empty() {
            caller_principals.push(caller.role_arn.clone());
        }
        if let Some(root) = caller_account_root {
            caller_principals.push(root);
        }
        let principal_refs: Vec<&str> = caller_principals.iter().map(String::as_str).collect();
        if !mapping.trusts_principal(&principal_refs)
            || !mapping.verify_external_id(params.external_id)
        {
            return Err(Error::Unauthorized);
        }

        let identity = caller
            .identity
            .as_deref()
            .cloned()
            .unwrap_or_else(|| Identity {
                provider: IdentityProvider::Local,
                issuer: mapping.issuer.clone(),
                subject: caller.user_id.chars().take(256).collect::<String>(),
                ..Identity::default()
            });

        let expires = now_secs
            .checked_add(duration_seconds)
            .ok_or(Error::InvalidArgument("STS expiration overflow"))?;
        let credentials = self
            .persist_issued_credentials(Issued {
                identity,
                role_arn: mapping.role_arn.clone(),
                session_name: params.role_session_name.to_owned(),
                expires,
                revoked: false,
                session_policy_json: params.policy_json.map(str::to_owned),
                chain_depth: next_depth,
                assumed_via_sts: true,
                caller_principals,
            })
            .await?;

        let assumed_role_id = format!("{}:{}", credentials.access_key_id, params.role_session_name);
        let assumed_role_arn = build_assumed_role_arn(&mapping.role_arn, params.role_session_name);
        Ok(AssumedRoleCredentials {
            credentials,
            assumed_role_id,
            assumed_role_arn,
        })
    }

    /// Authenticate a SigV4 `service="sts"` request and return the caller's identity metadata.
    pub async fn get_caller_identity_sigv4(
        &self,
        request: SigV4Request<'_>,
    ) -> Result<CallerIdentity> {
        let _permit = self.enter()?;
        let now = crate::now()?;
        self.get_caller_identity_sigv4_at(request, now).await
    }

    pub(crate) async fn get_caller_identity_sigv4_at(
        &self,
        request: SigV4Request<'_>,
        now_secs: u64,
    ) -> Result<CallerIdentity> {
        let (_, session) = self
            .authenticate_sts_caller_at(request, "sts:GetCallerIdentity", now_secs)
            .await?;
        Ok(CallerIdentity {
            account_id: session.account_id.clone(),
            arn: session.caller_arn(),
            user_id: session.user_id.clone(),
        })
    }

    async fn authenticate_sts_caller_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        now_secs: u64,
    ) -> Result<(String, SigningSession)> {
        let verifier = SigV4Verifier::new(STS_SIGV4_REGION, &["sts"], STS_SIGV4_CLOCK_SKEW_SECS);
        let validated = verifier.parse_and_validate_at(request, now_secs)?;
        let supplied_token = single_optional_header(request.headers, "x-amz-security-token")?;
        let access_key = validated.access_key().to_owned();
        let session = self
            .signing_session_inner(&access_key)
            .await?
            .ok_or(Error::Unauthorized)?;
        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(Error::Unauthorized);
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(actual)) if ct_eq(expected, actual) => {}
            (None, None) => {}
            _ => return Err(Error::Unauthorized),
        }
        validated.verify_signature(&session.credential.secret_key)?;
        session.check_quarantine(action)?;
        Ok((access_key, session))
    }
}

pub(super) fn parse_role_account_and_name(role_arn: &str) -> (Option<&str>, Option<&str>) {
    let Some(rest) = role_arn.strip_prefix("arn:aws:iam::") else {
        return (None, None);
    };
    let Some((account, tail)) = rest.split_once(":role/") else {
        return (None, None);
    };
    let account_opt = (!account.is_empty()).then_some(account);
    let role_name = tail.rsplit('/').next().filter(|name| !name.is_empty());
    (account_opt, role_name)
}

pub(super) fn build_assumed_role_arn(role_arn: &str, session_name: &str) -> String {
    let (account, role_name) = parse_role_account_and_name(role_arn);
    let account = account.unwrap_or(DEFAULT_ACCOUNT_ID);
    let role_name = role_name.unwrap_or("role");
    format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}")
}

pub(super) fn build_caller_identity_arn(
    account_id: &str,
    role_arn: &str,
    session_name: Option<&str>,
    user_id: &str,
) -> String {
    if !role_arn.is_empty() {
        if let Some(session_name) = session_name {
            return build_assumed_role_arn(role_arn, session_name);
        }
        return role_arn.to_owned();
    }
    let account = if account_id.is_empty() {
        DEFAULT_ACCOUNT_ID
    } else {
        account_id
    };
    format!("arn:aws:iam::{account}:user/{user_id}")
}

fn single_optional_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument("duplicate request header"));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| Error::InvalidArgument("non-ASCII request header"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, Mapping, OidcConfig,
        oidc::JwtAlgorithm,
        rbac::{Policy as RbacPolicy, Settings as RbacSettings},
        records,
        session::Principal,
        sigv4::{SigV4Credentials, sha256_hex, sign_v4},
        sts::{CachedSigningSession, key as sts_key},
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use bytes::Bytes;
    use contracts::{
        StateCondition, StateMutation, StatePage, StateStore, StateValue,
        security_shield::QuarantinedPrincipal,
    };
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use http_body_util::Full;
    use hyper::{Request, Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::{ChunkId, MutexExt};
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Instant,
    };

    #[derive(Default)]
    struct MemoryStore(Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateStore for MemoryStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.0.lock_or_recover().get(key).cloned().map(Into::into))
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.0
                .lock_or_recover()
                .insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.0.lock_or_recover().remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let data = self.0.lock_or_recover();
            let mut keys: Vec<_> = data
                .keys()
                .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .cloned()
                .collect();
            let next_cursor = if keys.len() > limit {
                keys.pop();
                keys.last().cloned()
            } else {
                None
            };
            Ok(StatePage { keys, next_cursor })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut data = self.0.lock_or_recover();
            for change in changes {
                let current = data.get(&change.key);
                let ok = match change.condition {
                    StateCondition::Any => true,
                    StateCondition::Missing => current.is_none(),
                    StateCondition::Revision(rev) => {
                        current.is_some_and(|val| ChunkId::from_bytes(val) == rev)
                    }
                };
                if !ok {
                    return Err(Error::Conflict("CAS".into()));
                }
            }
            for change in changes {
                match &change.value {
                    Some(v) => {
                        data.insert(change.key.clone(), v.clone());
                    }
                    None => {
                        data.remove(&change.key);
                    }
                }
            }
            Ok(())
        }
    }

    struct MockOidcIdp {
        issuer: String,
        key: SigningKey,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockOidcIdp {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockOidcIdp {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let issuer = format!("http://{}", listener.local_addr().unwrap());
            let key = SigningKey::from_bytes(&[31; 32]);
            let jwks = json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "k1",
                    "alg": "EdDSA",
                    "use": "sig",
                    "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
                }]
            });
            let server_issuer = issuer.clone();
            let task = tokio::spawn(async move {
                loop {
                    let (stream, _) = streaming::net::accept_resilient(&listener).await;
                    let iss = server_issuer.clone();
                    let jwks_doc = jwks.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let iss = iss.clone();
                            let jwks_doc = jwks_doc.clone();
                            async move {
                                let payload = match req.uri().path() {
                                    "/.well-known/openid-configuration" => json!({
                                        "issuer": iss,
                                        "authorization_endpoint": format!("{iss}/authorize"),
                                        "token_endpoint": format!("{iss}/token"),
                                        "jwks_uri": format!("{iss}/jwks"),
                                    }),
                                    "/jwks" => jwks_doc,
                                    _ => json!({}),
                                };
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::from(payload.to_string()),
                                )))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            Self { issuer, key, task }
        }

        fn token(&self, sub: &str, groups: &[&str]) -> String {
            let now = crate::now().unwrap();
            let claims = json!({
                "iss": self.issuer,
                "sub": sub,
                "aud": "console",
                "iat": now.saturating_sub(1),
                "exp": now + 3600,
                "groups": groups,
            });
            let der = self.key.to_pkcs8_der().unwrap();
            let mut header = jsonwebtoken::Header::new(JwtAlgorithm::EdDSA);
            header.kid = Some("k1".into());
            jsonwebtoken::encode(
                &header,
                &claims,
                &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
            )
            .unwrap()
        }
    }

    const ROLE_ENTRY: &str = "arn:aws:iam::123456789012:role/entry-app";
    const ROLE_HOP1: &str = "arn:aws:iam::123456789012:role/hop-one";
    const ROLE_HOP2: &str = "arn:aws:iam::123456789012:role/hop-two";
    const ROLE_HOP3: &str = "arn:aws:iam::123456789012:role/hop-three";
    const ROLE_DATA: &str = "arn:aws:iam::123456789012:role/multi-service";

    fn mapping_entry(issuer: &str) -> Mapping {
        Mapping {
            role_arn: ROLE_ENTRY.to_owned(),
            issuer: issuer.to_owned(),
            subjects_any: vec!["alice".to_owned()],
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:*", "sts:AssumeRole"], "Resource": "*"}
                ]
            })
            .to_string(),
            trusted_principals: Vec::new(),
            external_id: None,
        }
    }

    fn mapping_hop1(issuer: &str) -> Mapping {
        Mapping {
            role_arn: ROLE_HOP1.to_owned(),
            issuer: issuer.to_owned(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "sts:AssumeRole"], "Resource": "*"}
                ]
            })
            .to_string(),
            trusted_principals: vec![ROLE_ENTRY.to_owned()],
            external_id: Some("ext-secret-123".to_owned()),
        }
    }

    fn mapping_hop2(issuer: &str) -> Mapping {
        Mapping {
            role_arn: ROLE_HOP2.to_owned(),
            issuer: issuer.to_owned(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "sts:AssumeRole"], "Resource": "*"}
                ]
            })
            .to_string(),
            trusted_principals: vec!["arn:aws:sts::123456789012:assumed-role/hop-one/*".to_owned()],
            external_id: None,
        }
    }

    fn mapping_hop3(issuer: &str) -> Mapping {
        Mapping {
            role_arn: ROLE_HOP3.to_owned(),
            issuer: issuer.to_owned(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
                ]
            })
            .to_string(),
            trusted_principals: Vec::new(),
            external_id: None,
        }
    }

    fn mapping_multi_service(issuer: &str) -> Mapping {
        Mapping {
            role_arn: ROLE_DATA.to_owned(),
            issuer: issuer.to_owned(),
            subjects_any: vec!["alice".to_owned()],
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:*", "gamjavector:*", "s3:GetObject"],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Deny",
                        "Action": "dynamodb:DeleteTable",
                        "Resource": "arn:aws:dynamodb:*:*:table/locked"
                    }
                ]
            })
            .to_string(),
            trusted_principals: vec![ROLE_ENTRY.to_owned()],
            external_id: None,
        }
    }

    fn amz_date_now() -> String {
        crate::http::iso8601(crate::now().unwrap()).replace(['-', ':'], "")
    }

    fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open).unwrap() + open.len();
        let end = xml[start..].find(&close).unwrap() + start;
        &xml[start..end]
    }

    async fn signed_sts_post(
        client: &reqwest::Client,
        addr: SocketAddr,
        path: &str,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        params: &[(&str, &str)],
    ) -> reqwest::Response {
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().copied())
            .finish();
        let host = addr.to_string();
        let amz_date = amz_date_now();
        let payload_hash = sha256_hex(form_body.as_bytes());
        let mut headers = vec![
            ("host", host.as_str()),
            ("x-amz-content-sha256", payload_hash.as_str()),
            ("x-amz-date", amz_date.as_str()),
        ];
        if let Some(tok) = session_token {
            headers.push(("x-amz-security-token", tok));
        }
        let authz = sign_v4(
            SigV4Credentials {
                access_key,
                secret_key,
                region: "us-east-1",
                service: "sts",
            },
            "POST",
            path,
            "",
            &headers,
            &amz_date,
            &payload_hash,
        );
        let mut req = client
            .post(format!("http://{addr}{path}"))
            .header("host", &host)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("authorization", authz)
            .body(form_body);
        if let Some(tok) = session_token {
            req = req.header("x-amz-security-token", tok);
        }
        req.send().await.unwrap()
    }

    #[tokio::test]
    async fn http_sts_assumerole_chaining_session_policy_external_id_quarantine_and_caller_id() {
        let idp = MockOidcIdp::start().await;
        let mut config = Config::new("http://127.0.0.1:33333").unwrap();
        config.allow_insecure_loopback = true;
        config.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".to_owned()));
        let mut oidc = OidcConfig::new(&idp.issuer, "console");
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        config.oidc = Some(oidc);
        config.initial_mappings = vec![
            mapping_entry(&idp.issuer),
            mapping_hop1(&idp.issuer),
            mapping_hop2(&idp.issuer),
            mapping_hop3(&idp.issuer),
        ];

        let store = Arc::new(MemoryStore::default());
        let auth = Authority::new(store.clone(), config).await.unwrap();
        let server = auth
            .clone()
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = server.local_addr();
        let client = reqwest::Client::new();

        // 1. AssumeRoleWithWebIdentity with narrowing inline Policy over HTTP /sts.
        let entry_session_policy = json!({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "sts:AssumeRole"], "Resource": "*"}
            ]
        })
        .to_string();
        let web_resp = client
            .post(format!("http://{addr}/sts"))
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_ENTRY),
                ("RoleSessionName", "web-entry"),
                ("WebIdentityToken", &idp.token("alice", &["devs"])),
                ("DurationSeconds", "1800"),
                ("Policy", &entry_session_policy),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(web_resp.status(), 200);
        let web_xml = web_resp.text().await.unwrap();
        let ak0 = xml_tag(&web_xml, "AccessKeyId").to_owned();
        let sk0 = xml_tag(&web_xml, "SecretAccessKey").to_owned();
        let tok0 = xml_tag(&web_xml, "SessionToken").to_owned();

        // Session policy narrowed s3:* -> s3:GetObject only (PutObject denied despite mapping).
        let s0 = auth.signing_session(&ak0).await.unwrap().unwrap();
        assert_eq!(s0.chain_depth(), 0);
        assert!(
            s0.allows("s3:GetObject", "arn:aws:s3:::finance/r.csv")
                .unwrap()
        );
        assert!(
            !s0.allows("s3:PutObject", "arn:aws:s3:::finance/r.csv")
                .unwrap()
        );
        assert!(
            auth.authorize(
                &ak0,
                Some(&tok0),
                "s3:GetObject",
                "arn:aws:s3:::finance/r.csv"
            )
            .await
            .unwrap()
        );
        assert!(
            !auth
                .authorize(
                    &ak0,
                    Some(&tok0),
                    "s3:PutObject",
                    "arn:aws:s3:::finance/r.csv"
                )
                .await
                .unwrap()
        );

        // 2. GetCallerIdentity via SigV4 POST / (standard AWS STS endpoint).
        let caller_resp = signed_sts_post(
            &client,
            addr,
            "/",
            &ak0,
            &sk0,
            Some(&tok0),
            &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        )
        .await;
        assert_eq!(caller_resp.status(), 200);
        let caller_xml = caller_resp.text().await.unwrap();
        assert!(caller_xml.contains("<GetCallerIdentityResponse"));
        assert_eq!(xml_tag(&caller_xml, "Account"), "123456789012");
        assert_eq!(
            xml_tag(&caller_xml, "Arn"),
            "arn:aws:sts::123456789012:assumed-role/entry-app/web-entry"
        );
        assert_eq!(xml_tag(&caller_xml, "UserId"), format!("{ak0}:web-entry"));

        // 3. ExternalId missing or wrong -> 403 AccessDenied.
        let missing_ext = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak0,
            &sk0,
            Some(&tok0),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP1),
                ("RoleSessionName", "hop1-sess"),
            ],
        )
        .await;
        assert_eq!(missing_ext.status(), 403);

        let wrong_ext = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak0,
            &sk0,
            Some(&tok0),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP1),
                ("RoleSessionName", "hop1-sess"),
                ("ExternalId", "ext-secret-124"),
            ],
        )
        .await;
        assert_eq!(wrong_ext.status(), 403);

        // Chaining TTL > 3600 -> 400 ValidationError.
        let bad_ttl = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak0,
            &sk0,
            Some(&tok0),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP1),
                ("RoleSessionName", "hop1-sess"),
                ("ExternalId", "ext-secret-123"),
                ("DurationSeconds", "3601"),
            ],
        )
        .await;
        assert_eq!(bad_ttl.status(), 400);

        // 4. Valid SigV4 AssumeRole hop 0 -> 1 with narrowing + escalation attempt in Policy.
        // Note: ROLE_HOP1 allows s3:GetObject, s3:PutObject, sts:AssumeRole;
        // session policy tries to grant s3:DeleteObject (escalation!) + s3:GetObject + sts:AssumeRole.
        let hop1_policy = json!({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:DeleteObject", "sts:AssumeRole"], "Resource": "*"}
            ]
        })
        .to_string();
        let hop1_resp = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak0,
            &sk0,
            Some(&tok0),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP1),
                ("RoleSessionName", "hop1-sess"),
                ("ExternalId", "ext-secret-123"),
                ("DurationSeconds", "3600"),
                ("Policy", &hop1_policy),
            ],
        )
        .await;
        assert_eq!(hop1_resp.status(), 200);
        let hop1_xml = hop1_resp.text().await.unwrap();
        assert!(hop1_xml.contains("<AssumeRoleResponse"));
        assert_eq!(
            xml_tag(&hop1_xml, "Arn"),
            "arn:aws:sts::123456789012:assumed-role/hop-one/hop1-sess"
        );
        let ak1 = xml_tag(&hop1_xml, "AccessKeyId").to_owned();
        let sk1 = xml_tag(&hop1_xml, "SecretAccessKey").to_owned();
        let tok1 = xml_tag(&hop1_xml, "SessionToken").to_owned();

        let s1 = auth.signing_session(&ak1).await.unwrap().unwrap();
        assert_eq!(s1.chain_depth(), 1);
        assert!(s1.allows("s3:GetObject", "arn:aws:s3:::finance/a").unwrap());
        // PutObject narrowed out by session policy; DeleteObject denied by mapping policy (no escalation!).
        assert!(!s1.allows("s3:PutObject", "arn:aws:s3:::finance/a").unwrap());
        assert!(
            !s1.allows("s3:DeleteObject", "arn:aws:s3:::finance/a")
                .unwrap()
        );

        // Attempting to assume hop2 from untrusted ak0 fails trusted_principals check.
        let untrusted = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak0,
            &sk0,
            Some(&tok0),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP2),
                ("RoleSessionName", "untrusted"),
            ],
        )
        .await;
        assert_eq!(untrusted.status(), 403);

        // 5. Valid chained AssumeRole hop 1 -> 2.
        let hop2_resp = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak1,
            &sk1,
            Some(&tok1),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP2),
                ("RoleSessionName", "hop2-sess"),
                ("DurationSeconds", "900"),
            ],
        )
        .await;
        assert_eq!(hop2_resp.status(), 200);
        let hop2_xml = hop2_resp.text().await.unwrap();
        let ak2 = xml_tag(&hop2_xml, "AccessKeyId").to_owned();
        let sk2 = xml_tag(&hop2_xml, "SecretAccessKey").to_owned();
        let tok2 = xml_tag(&hop2_xml, "SessionToken").to_owned();
        let s2 = auth.signing_session(&ak2).await.unwrap().unwrap();
        assert_eq!(s2.chain_depth(), 2);

        // 6. Chaining depth >= 2 MUST be denied even when mapping & caller allow sts:AssumeRole.
        let hop3_resp = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak2,
            &sk2,
            Some(&tok2),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP3),
                ("RoleSessionName", "hop3-denied"),
            ],
        )
        .await;
        assert_eq!(hop3_resp.status(), 403);

        // 7. QuarantineSet immediately blocks both AssumeRole and GetCallerIdentity.
        auth.quarantine_principal(QuarantinedPrincipal {
            principal_id: "alice".into(),
            reason: "compromised".into(),
            incident_id: "inc-42".into(),
            worm_lock_id: None,
            quarantined_at_ms: 1000,
            quarantined_by: "test".into(),
        })
        .unwrap();
        let q_caller = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak1,
            &sk1,
            Some(&tok1),
            &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        )
        .await;
        assert_eq!(q_caller.status(), 403);
        let q_caller_xml = q_caller.text().await.unwrap();
        assert!(q_caller_xml.contains(contracts::QUARANTINED_PRINCIPAL_MESSAGE));

        let q_assume = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak1,
            &sk1,
            Some(&tok1),
            &[
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", ROLE_HOP2),
                ("RoleSessionName", "blocked"),
            ],
        )
        .await;
        assert_eq!(q_assume.status(), 403);
        assert!(
            q_assume
                .text()
                .await
                .unwrap()
                .contains(contracts::QUARANTINED_PRINCIPAL_MESSAGE)
        );

        assert!(auth.unquarantine_principal("alice").is_some());
        let restored_caller = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak1,
            &sk1,
            Some(&tok1),
            &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        )
        .await;
        assert_eq!(restored_caller.status(), 200);

        // 8. Live expiration rejects GetCallerIdentity even while cached.
        let key_ak2 = sts_key(&ak2).unwrap();
        let mut issued2: Issued = records::decode(&store.load(&key_ak2).unwrap().unwrap()).unwrap();
        issued2.expires = crate::now().unwrap().saturating_sub(1);
        store
            .save(&key_ak2, &records::encode(&issued2).unwrap())
            .unwrap();
        auth.sts_cache.invalidate_access(&ak2);
        let exp_caller = signed_sts_post(
            &client,
            addr,
            "/sts",
            &ak2,
            &sk2,
            Some(&tok2),
            &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        )
        .await;
        assert_eq!(exp_caller.status(), 403);

        // 9. Mapping update removing trusted_principals immediately revokes issued hop1 session.
        let admin = auth.create_session(Principal::LocalAdmin).await.unwrap();
        let mut updated_hop1 = mapping_hop1(&idp.issuer);
        updated_hop1.trusted_principals =
            vec!["arn:aws:iam::123456789012:role/someone-else".into()];
        auth.upsert_mapping(&admin.cookie, &admin.csrf_token, updated_hop1)
            .await
            .unwrap();
        assert!(auth.signing_session(&ak1).await.unwrap().is_none());

        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dynamodb_and_vector_sts_sessions_enforce_intersection_and_rbac() {
        let idp = MockOidcIdp::start().await;
        let mut config = Config::new("http://127.0.0.1:33333").unwrap();
        config.allow_insecure_loopback = true;
        config.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".to_owned()));
        let mut oidc = OidcConfig::new(&idp.issuer, "console");
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        config.oidc = Some(oidc);
        config.rbac = Some(Arc::new(
            RbacPolicy::new(RbacSettings {
                scopes: vec!["groups".into()],
                default_role: None,
                policy_csv: "g, groups:devs, role:data\n\
                             p, role:data, tables, get, orders_*, allow\n\
                             p, role:data, tables, put, orders_pub, allow\n\
                             p, role:data, tables, get, orders_secret, deny\n\
                             p, role:data, vectors, get, docs_*, allow\n\
                             p, role:data, credentials, create, arn:aws:iam::123456789012:role/multi-service, allow"
                    .into(),
            })
            .unwrap(),
        ));
        config.initial_mappings = vec![
            mapping_entry(&idp.issuer),
            mapping_multi_service(&idp.issuer),
        ];

        let auth = Authority::new(Arc::new(MemoryStore::default()), config)
            .await
            .unwrap();

        let entry_creds = auth
            .assume_role_with_web_identity(&idp.token("alice", &["devs"]), ROLE_ENTRY, "e1", 900)
            .await
            .unwrap();

        let form_body = b"Action=AssumeRole&Version=2011-06-15";
        let amz_date = amz_date_now();
        let payload_hash = sha256_hex(form_body);
        let authz = sign_v4(
            SigV4Credentials {
                access_key: &entry_creds.access_key_id,
                secret_key: &entry_creds.secret_access_key,
                region: "us-east-1",
                service: "sts",
            },
            "POST",
            "/sts",
            "",
            &[
                ("host", "127.0.0.1"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", &amz_date),
                ("x-amz-security-token", &entry_creds.session_token),
            ],
            &amz_date,
            &payload_hash,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", "127.0.0.1".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert(
            "x-amz-security-token",
            entry_creds.session_token.parse().unwrap(),
        );
        headers.insert("authorization", authz.parse().unwrap());

        let narrowing = json!({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "gamjavector:QueryVectors", "gamjavector:CompactVectors"],
                    "Resource": "*"
                }
            ]
        })
        .to_string();
        let data_creds = auth
            .assume_role_sigv4(
                SigV4Request {
                    method: "POST",
                    path: "/sts",
                    query: "",
                    headers: &headers,
                    body: form_body,
                },
                AssumeRoleRequest {
                    role_arn: ROLE_DATA,
                    role_session_name: "data-worker",
                    duration_seconds: Some(900),
                    policy_json: Some(&narrowing),
                    external_id: None,
                },
            )
            .await
            .unwrap();

        let session = auth
            .signing_session(&data_creds.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();

        // Allowed by Mapping AND Session Policy AND RBAC:
        assert!(
            session
                .allows(
                    "dynamodb:GetItem",
                    "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub"
                )
                .unwrap()
        );
        assert!(
            session
                .allows(
                    "dynamodb:PutItem",
                    "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub"
                )
                .unwrap()
        );
        assert!(
            session
                .allows(
                    "gamjavector:QueryVectors",
                    "arn:aws:gamjavector:us-east-1:0:index/docs_main"
                )
                .unwrap()
        );
        assert!(
            session
                .allows(
                    "gamjavector:QueryVectors",
                    "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub"
                )
                .unwrap()
        );

        // Denied by RBAC explicit deny:
        assert!(
            !session
                .allows(
                    "dynamodb:GetItem",
                    "arn:aws:dynamodb:us-east-1:000000000000:table/orders_secret"
                )
                .unwrap()
        );
        // Denied by RBAC (CompactVectors -> put, and docs_* only has get):
        assert!(
            !session
                .allows(
                    "gamjavector:CompactVectors",
                    "arn:aws:gamjavector:us-east-1:0:index/docs_main"
                )
                .unwrap()
        );
        // Denied by Session Policy narrowing (s3:GetObject omitted from session policy):
        assert!(
            !session
                .allows("s3:GetObject", "arn:aws:s3:::bucket/obj")
                .unwrap()
        );
    }

    #[tokio::test]
    async fn cached_static_style_session_without_token_authenticates_sts_sigv4() {
        let idp = MockOidcIdp::start().await;
        let mut config = Config::new("http://127.0.0.1:33333").unwrap();
        config.allow_insecure_loopback = true;
        config.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".to_owned()));
        let mut oidc = OidcConfig::new(&idp.issuer, "console");
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        config.oidc = Some(oidc);
        config.initial_mappings = vec![mapping_entry(&idp.issuer)];
        let auth = Authority::new(Arc::new(MemoryStore::default()), config)
            .await
            .unwrap();

        let static_ak = "GJSA00000000000000000000000000000001";
        let static_sk = "static-secret-key-for-sts-caller-id-test";
        let epoch = auth.sts_cache.epoch();
        auth.sts_cache.insert_if_epoch(
            static_ak,
            Arc::new(CachedSigningSession {
                secret_key: static_sk.to_owned(),
                session_token: None,
                expires_at: None,
                principal: format!("sa:{static_ak}"),
                policy: Arc::new(
                    Policy::parse(
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}"#,
                    )
                    .unwrap(),
                ),
                session_policy: None,
                identity: None,
                chain_depth: 0,
                role_arn: String::new(),
                account_id: DEFAULT_ACCOUNT_ID.to_owned(),
                user_id: static_ak.to_owned(),
                session_name: None,
                cached_at: Instant::now(),
            }),
            epoch,
        );

        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let amz_date = amz_date_now();
        let payload_hash = sha256_hex(body);
        let authz = sign_v4(
            SigV4Credentials {
                access_key: static_ak,
                secret_key: static_sk,
                region: "us-east-1",
                service: "sts",
            },
            "POST",
            "/sts",
            "",
            &[
                ("host", "127.0.0.1"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", &amz_date),
            ],
            &amz_date,
            &payload_hash,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", "127.0.0.1".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert("authorization", authz.parse().unwrap());

        let caller = auth
            .get_caller_identity_sigv4(SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &headers,
                body,
            })
            .await
            .unwrap();
        assert_eq!(caller.account_id, DEFAULT_ACCOUNT_ID);
        assert_eq!(caller.user_id, static_ak);
        assert_eq!(
            caller.arn,
            format!("arn:aws:iam::{DEFAULT_ACCOUNT_ID}:user/{static_ak}")
        );
    }
}
