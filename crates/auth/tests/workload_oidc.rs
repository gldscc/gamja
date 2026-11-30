#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use auth::{
    Authority, Config, ExternalAuthState, Mapping, OidcConfig, OriginAuthFileSettings,
    WorkloadOidcConfig, oidc::JwtAlgorithm, rbac,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{ChunkId, Error, Result};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for Memory {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Into::into))
    }

    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let data = self.0.lock().unwrap();
        let mut keys: Vec<_> = data
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage {
            keys,
            next_cursor: next,
        })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut data = self.0.lock().unwrap();
        for change in changes {
            let current = data.get(&change.key);
            if !match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(rev) => {
                    current.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                }
            } {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for change in changes {
            match &change.value {
                Some(value) => {
                    data.insert(change.key.clone(), value.clone());
                }
                None => {
                    data.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct MockIssuerServer {
    base_url: String,
    discovery_hits: Arc<AtomicUsize>,
    jwks_hits: Arc<AtomicUsize>,
    discovery_doc: Arc<Mutex<Value>>,
    #[allow(dead_code)]
    jwks_doc: Arc<Mutex<Value>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockIssuerServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockIssuerServer {
    async fn start<F>(build_discovery: F, jwks: Value) -> Self
    where
        F: FnOnce(&str) -> Value,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let discovery_doc = Arc::new(Mutex::new(build_discovery(&base_url)));
        let jwks_doc = Arc::new(Mutex::new(jwks));
        let discovery_hits = Arc::new(AtomicUsize::new(0));
        let jwks_hits = Arc::new(AtomicUsize::new(0));

        let d_doc = discovery_doc.clone();
        let j_doc = jwks_doc.clone();
        let d_hits = discovery_hits.clone();
        let j_hits = jwks_hits.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let d_doc = d_doc.clone();
                let j_doc = j_doc.clone();
                let d_hits = d_hits.clone();
                let j_hits = j_hits.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let d_doc = d_doc.clone();
                        let j_doc = j_doc.clone();
                        let d_hits = d_hits.clone();
                        let j_hits = j_hits.clone();
                        async move {
                            let (status, body) = match req.uri().path() {
                                "/.well-known/openid-configuration" => {
                                    d_hits.fetch_add(1, Ordering::SeqCst);
                                    (200, d_doc.lock().unwrap().to_string())
                                }
                                "/jwks" | "/openid/v1/jwks" | "/custom-jwks" => {
                                    j_hits.fetch_add(1, Ordering::SeqCst);
                                    (200, j_doc.lock().unwrap().to_string())
                                }
                                _ => (404, "{}".to_owned()),
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        Self {
            base_url,
            discovery_hits,
            jwks_hits,
            discovery_doc,
            jwks_doc,
            task,
        }
    }
}

fn ed25519_keypair(seed: u8, kid: &str) -> (SigningKey, Value) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "alg": "EdDSA",
        "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
    });
    (key, jwk)
}

fn sign_eddsa(key: &SigningKey, kid: &str, claims: &Value) -> String {
    let der = key.to_pkcs8_der().unwrap();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
}

fn es256_keypair(kid: &str) -> (Vec<u8>, Value) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = pair.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
        "x": x,
        "y": y,
    });
    (pkcs8.as_ref().to_vec(), jwk)
}

fn sign_es256(pkcs8_der: &[u8], kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ec_der(pkcs8_der)).unwrap()
}

fn es384_keypair(kid: &str) -> (Vec<u8>, Value) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = pair.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 97);
    assert_eq!(pub_bytes[0], 0x04);
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..49]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[49..97]);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-384",
        "kid": kid,
        "alg": "ES384",
        "use": "sig",
        "x": x,
        "y": y,
    });
    (pkcs8.as_ref().to_vec(), jwk)
}

fn sign_es384(pkcs8_der: &[u8], kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES384);
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ec_der(pkcs8_der)).unwrap()
}

fn base_config() -> Config {
    let mut cfg = Config::new("http://127.0.0.1:39111").unwrap();
    cfg.allow_insecure_loopback = true;
    cfg
}

#[tokio::test]
async fn k8s_discovery_without_interactive_endpoints_verifies_jwt_and_rejects_login_flow()
-> Result<()> {
    let (ed_key, ed_jwk) = ed25519_keypair(11, "k8s-sa-key-1");
    let k8s_idp = MockIssuerServer::start(
        |issuer| {
            json!({
                "issuer": issuer,
                "jwks_uri": format!("{issuer}/openid/v1/jwks"),
                "response_types_supported": ["id_token"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"]
            })
        },
        json!({ "keys": [ed_jwk] }),
    )
    .await;

    let mut cfg = base_config();
    let mut primary = OidcConfig::new(&k8s_idp.base_url, "sts.gamja.internal");
    primary.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.oidc = Some(primary);

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;

    // Discovery probe succeeds with optional interactive endpoints as None.
    let probe = authority.test_oidc_discovery(&k8s_idp.base_url).await;
    assert!(probe.ok, "probe error: {:?}", probe.error);
    assert_eq!(probe.issuer.as_deref(), Some(k8s_idp.base_url.as_str()));
    assert_eq!(probe.authorization_endpoint, None);
    assert_eq!(probe.token_endpoint, None);
    assert_eq!(
        probe.jwks_uri.as_deref(),
        Some(format!("{}/openid/v1/jwks", k8s_idp.base_url).as_str())
    );

    // JWT verification succeeds using issuer + jwks_uri only.
    let now = now_secs();
    let token = sign_eddsa(
        &ed_key,
        "k8s-sa-key-1",
        &json!({
            "iss": k8s_idp.base_url,
            "sub": "system:serviceaccount:default:reader",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    let identity = authority.verify_identity(&token).await?;
    assert_eq!(identity.subject, "system:serviceaccount:default:reader");

    // Interactive browser login flow must explicitly error when authorization_endpoint is None.
    assert!(authority.oidc_start().await.is_err());

    // Even if authorization_endpoint is present while token_endpoint is None, login flow must error.
    *k8s_idp.discovery_doc.lock().unwrap() = json!({
        "issuer": k8s_idp.base_url,
        "authorization_endpoint": format!("{}/authorize", k8s_idp.base_url),
        "jwks_uri": format!("{}/openid/v1/jwks", k8s_idp.base_url),
    });
    authority
        .reload_external_auth((*authority.active_external_auth()).clone())
        .await?;
    assert!(authority.oidc_start().await.is_err());

    // Simulate discovery dropping token_endpoint between oidc_start and oidc_callback/exchange.
    let mut short_ttl_cfg = (*authority.active_external_auth()).clone();
    if let Some(oidc) = short_ttl_cfg.oidc.as_mut() {
        oidc.cache_ttl = Duration::from_millis(20);
        oidc.refresh_cooldown = Duration::from_millis(10);
    }
    *k8s_idp.discovery_doc.lock().unwrap() = json!({
        "issuer": k8s_idp.base_url,
        "authorization_endpoint": format!("{}/authorize", k8s_idp.base_url),
        "token_endpoint": format!("{}/token", k8s_idp.base_url),
        "jwks_uri": format!("{}/openid/v1/jwks", k8s_idp.base_url),
        "code_challenge_methods_supported": ["S256"]
    });
    authority.reload_external_auth(short_ttl_cfg).await?;
    let started = authority.oidc_start().await?;
    let state_param = url::Url::parse(&started.authorization_url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(35)).await;
    *k8s_idp.discovery_doc.lock().unwrap() = json!({
        "issuer": k8s_idp.base_url,
        "authorization_endpoint": format!("{}/authorize", k8s_idp.base_url),
        "jwks_uri": format!("{}/openid/v1/jwks", k8s_idp.base_url),
    });
    assert!(
        authority
            .oidc_callback(&state_param, "dummy-code", &started.pending_cookie)
            .await
            .is_err()
    );

    authority.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn primary_sso_and_k8s_workload_sa_verify_simultaneously_with_claim_normalization()
-> Result<()> {
    let (sso_key, sso_jwk) = ed25519_keypair(21, "sso-kid");
    let sso_idp = MockIssuerServer::start(
        |issuer| {
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "code_challenge_methods_supported": ["S256"]
            })
        },
        json!({ "keys": [sso_jwk] }),
    )
    .await;

    let (k8s_key_der, k8s_jwk) = es256_keypair("k8s-es256-1");
    let k8s_idp = MockIssuerServer::start(
        |issuer| {
            json!({
                "issuer": issuer,
                "jwks_uri": format!("{issuer}/openid/v1/jwks")
            })
        },
        json!({ "keys": [k8s_jwk] }),
    )
    .await;

    let mut cfg = base_config();
    let mut primary = OidcConfig::new(&sso_idp.base_url, "gamja-console");
    primary.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.oidc = Some(primary);

    let k8s_workload = WorkloadOidcConfig::new(
        "k8s-prod",
        &k8s_idp.base_url,
        vec!["sts.gamja.internal".into(), "s3.gamja.internal".into()],
    );
    assert_eq!(
        k8s_workload.allowed_algorithms,
        vec![
            JwtAlgorithm::RS256,
            JwtAlgorithm::ES256,
            JwtAlgorithm::EdDSA
        ]
    );
    cfg.workload_oidc = vec![k8s_workload];
    let rbac_policy = Arc::new(rbac::Policy::new(rbac::Settings {
        scopes: vec![
            "groups".into(),
            "k8s_namespace".into(),
            "k8s_service_account".into(),
        ],
        default_role: None,
        policy_csv:
            "g, k8s_namespace:prod-apps, role:workload\np, role:workload, objects, get, *, allow"
                .into(),
    })?);
    cfg.rbac = Some(Arc::clone(&rbac_policy));
    cfg.initial_mappings = vec![Mapping {
        role_arn: "arn:aws:iam::123456789012:role/k8s-payments".into(),
        issuer: k8s_idp.base_url.clone(),
        subjects_any: vec!["system:serviceaccount:prod-apps:payments-worker".into()],
        groups_any: Vec::new(),
        roles_any: Vec::new(),
        allow_any_authenticated: false,
        console_admin: false,
        enabled: true,
        policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::payments/*"}]}"#.into(),
        trusted_principals: Vec::new(),
        external_id: None,
    }];

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let now = now_secs();

    // 1. Primary SSO token verifies cleanly.
    let sso_token = sign_eddsa(
        &sso_key,
        "sso-kid",
        &json!({
            "iss": sso_idp.base_url,
            "sub": "alice",
            "aud": "gamja-console",
            "iat": now - 5,
            "exp": now + 600,
            "email": "alice@example.com",
            "email_verified": true,
            "groups": ["operators"],
        }),
    );
    let sso_id = authority.verify_identity(&sso_token).await?;
    assert_eq!(sso_id.issuer, sso_idp.base_url);
    assert_eq!(sso_id.subject, "alice");
    assert_eq!(sso_id.email.as_deref(), Some("alice@example.com"));
    assert_eq!(sso_id.groups, vec!["operators"]);
    assert!(!sso_id.claims.contains_key("k8s_namespace"));

    // 2. K8s Projected ServiceAccount token verifies cleanly & extracts nested kubernetes.io claims.
    let k8s_token = sign_es256(
        &k8s_key_der,
        "k8s-es256-1",
        &json!({
            "iss": k8s_idp.base_url,
            "sub": "system:serviceaccount:prod-apps:payments-worker",
            "aud": ["sts.gamja.internal", "extra-aud"],
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 3600,
            "groups": ["system:serviceaccounts:prod-apps"],
            "kubernetes.io": {
                "namespace": "prod-apps",
                "serviceaccount": {
                    "name": "payments-worker",
                    "uid": "sa-uid-123"
                },
                "pod": {
                    "name": "payments-worker-7d9c8f-abcde",
                    "uid": "pod-uid-456"
                },
                "warnafter": now + 3000
            }
        }),
    );
    let k8s_id = authority.verify_identity(&k8s_token).await?;
    assert_eq!(k8s_id.issuer, k8s_idp.base_url);
    assert_eq!(
        k8s_id.subject,
        "system:serviceaccount:prod-apps:payments-worker"
    );
    assert_eq!(k8s_id.groups, vec!["system:serviceaccounts:prod-apps"]);
    assert_eq!(
        k8s_id.claims.get("k8s_namespace"),
        Some(&vec!["prod-apps".to_owned()])
    );
    assert_eq!(
        k8s_id.claims.get("k8s_service_account"),
        Some(&vec!["payments-worker".to_owned()])
    );
    assert_eq!(
        k8s_id.claims.get("k8s_pod"),
        Some(&vec!["payments-worker-7d9c8f-abcde".to_owned()])
    );

    // RBAC binds normalized k8s_namespace claim seamlessly.
    let access = rbac_policy.bind(&k8s_id);
    assert!(access.allows("objects", "get", "anything"));

    // STS AssumeRoleWithWebIdentity issues credentials for the K8s SA workload token.
    let creds = authority
        .assume_role_with_web_identity(
            &k8s_token,
            "arn:aws:iam::123456789012:role/k8s-payments",
            "k8s-pod-session",
            900,
        )
        .await?;
    assert!(creds.access_key_id.starts_with("GJAS"));

    // Malformed / oversized K8s nested claims must fail closed.
    for bad_k8s in [
        json!("not-an-object"),
        json!({"namespace": ""}),
        json!({"namespace": "a".repeat(257)}),
        json!({"namespace": "bad\nns"}),
        json!({"serviceaccount": "not-an-object"}),
        json!({"pod": {"name": 123}}),
    ] {
        let bad_token = sign_es256(
            &k8s_key_der,
            "k8s-es256-1",
            &json!({
                "iss": k8s_idp.base_url,
                "sub": "system:serviceaccount:prod-apps:payments-worker",
                "aud": "sts.gamja.internal",
                "iat": now - 5,
                "exp": now + 600,
                "kubernetes.io": bad_k8s,
            }),
        );
        assert!(matches!(
            authority.verify_identity(&bad_token).await,
            Err(Error::Unauthorized)
        ));
    }

    authority.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn jwks_uri_override_skips_discovery_and_enforces_rejections() -> Result<()> {
    let (ed_key, ed_jwk) = ed25519_keypair(31, "override-kid");
    let jwks_server = MockIssuerServer::start(
        |issuer| json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")}),
        json!({ "keys": [ed_jwk] }),
    )
    .await;

    let (unregistered_key, _) = ed25519_keypair(32, "other-kid");

    let mut cfg = base_config();
    // Issuer URL is non-routable cluster-local identifier, while jwks_uri_override points to real JWKS endpoint.
    let logical_issuer = "https://kubernetes.default.svc.cluster.local";
    let mut workload = WorkloadOidcConfig::new(
        "k8s-override",
        logical_issuer,
        vec!["sts.gamja.internal".into()],
    );
    workload.jwks_uri_override = Some(format!("{}/custom-jwks", jwks_server.base_url));
    workload.allowed_algorithms = vec![JwtAlgorithm::EdDSA];

    let mut disabled = WorkloadOidcConfig::new(
        "disabled-idp",
        "https://disabled.example.com",
        vec!["sts.gamja.internal".into()],
    );
    disabled.enabled = false;

    cfg.workload_oidc = vec![workload, disabled];

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let now = now_secs();

    let valid_token = sign_eddsa(
        &ed_key,
        "override-kid",
        &json!({
            "iss": logical_issuer,
            "sub": "system:serviceaccount:ml:trainer",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    let identity = authority.verify_identity(&valid_token).await?;
    assert_eq!(identity.issuer, logical_issuer);
    assert_eq!(identity.subject, "system:serviceaccount:ml:trainer");
    assert_eq!(jwks_server.discovery_hits.load(Ordering::SeqCst), 0);
    assert_eq!(jwks_server.jwks_hits.load(Ordering::SeqCst), 1);

    // Unregistered issuer & disabled issuer fail closed with 0 HTTP hits.
    for bad_iss in [
        "https://unregistered.example.com",
        "https://disabled.example.com",
    ] {
        let tok = sign_eddsa(
            &unregistered_key,
            "other-kid",
            &json!({
                "iss": bad_iss,
                "sub": "workload",
                "aud": "sts.gamja.internal",
                "iat": now - 5,
                "exp": now + 600,
            }),
        );
        assert!(matches!(
            authority.verify_identity(&tok).await,
            Err(Error::Unauthorized)
        ));
    }
    assert_eq!(jwks_server.discovery_hits.load(Ordering::SeqCst), 0);
    assert_eq!(jwks_server.jwks_hits.load(Ordering::SeqCst), 1);

    // Wrong audience, expired, future iat, future nbf, and disallowed alg all rejected fail-closed.
    for invalid_claims in [
        json!({"iss": logical_issuer, "sub": "s", "aud": "wrong-aud", "iat": now - 5, "exp": now + 600}),
        json!({"iss": logical_issuer, "sub": "s", "aud": "sts.gamja.internal", "iat": now - 600, "exp": now - 1}),
        json!({"iss": logical_issuer, "sub": "s", "aud": "sts.gamja.internal", "iat": now + 60, "exp": now + 600}),
        json!({"iss": logical_issuer, "sub": "s", "aud": "sts.gamja.internal", "iat": now - 5, "nbf": now + 60, "exp": now + 600}),
        json!({"iss": logical_issuer, "sub": "s", "aud": "sts.gamja.internal", "iat": now - 5, "exp": now + 90_000}),
    ] {
        let tok = sign_eddsa(&ed_key, "override-kid", &invalid_claims);
        assert!(matches!(
            authority.verify_identity(&tok).await,
            Err(Error::Unauthorized)
        ));
    }

    // Disallowed algorithm (HS256 & ES256 when only EdDSA allowed) rejected.
    let (ec_der, _) = es256_keypair("override-kid");
    let es_tok = sign_es256(
        &ec_der,
        "override-kid",
        &json!({
            "iss": logical_issuer,
            "sub": "s",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    assert!(matches!(
        authority.verify_identity(&es_tok).await,
        Err(Error::Unauthorized)
    ));

    let mut hs_header = Header::new(Algorithm::HS256);
    hs_header.kid = Some("override-kid".into());
    let hs_tok = jsonwebtoken::encode(
        &hs_header,
        &json!({
            "iss": logical_issuer,
            "sub": "s",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
        &EncodingKey::from_secret(b"forged-hmac-secret").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        authority.verify_identity(&hs_tok).await,
        Err(Error::Unauthorized)
    ));

    authority.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn seventeen_issuer_bounded_caches_and_arcswap_hot_reload_work_seamlessly() -> Result<()> {
    let mut keys = Vec::new();
    let mut servers = Vec::new();
    for idx in 0..17u8 {
        let kid = format!("kid-{idx}");
        let (key, jwk) = ed25519_keypair(50 + idx, &kid);
        let server = MockIssuerServer::start(
            |issuer| json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")}),
            json!({ "keys": [jwk] }),
        )
        .await;
        keys.push((kid, key));
        servers.push(server);
    }

    let mut cfg = base_config();
    let mut primary = OidcConfig::new(&servers[0].base_url, "primary-aud");
    primary.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.oidc = Some(primary);
    for (idx, server) in servers.iter().enumerate().skip(1) {
        let mut w = WorkloadOidcConfig::new(
            format!("workload-{idx}"),
            &server.base_url,
            vec!["sts.gamja.internal".into()],
        );
        w.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        cfg.workload_oidc.push(w);
    }

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let now = now_secs();

    // All 17 issuers verify and populate the 17-slot bounded Discovery/JWKS maps.
    for idx in 0..17usize {
        let aud = if idx == 0 {
            "primary-aud"
        } else {
            "sts.gamja.internal"
        };
        let (kid, key) = &keys[idx];
        let tok = sign_eddsa(
            key,
            kid,
            &json!({
                "iss": servers[idx].base_url,
                "sub": format!("sub-{idx}"),
                "aud": aud,
                "iat": now - 5,
                "exp": now + 600,
            }),
        );
        let id = authority.verify_identity(&tok).await?;
        assert_eq!(id.subject, format!("sub-{idx}"));
    }
    assert_eq!(authority.jwks_cache_stats().await.0, 17);

    // Hot-reload via ArcSwap: keep workload-1, disable workload-2, add OriginAuthFileSettings workload.
    let (new_key, new_jwk) = ed25519_keypair(99, "hot-kid");
    let hot_server = MockIssuerServer::start(
        |issuer| json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")}),
        json!({ "keys": [new_jwk] }),
    )
    .await;

    let settings: OriginAuthFileSettings = serde_json::from_value(json!({
        "public_origin": "http://127.0.0.1:39111",
        "allow_insecure_loopback": true,
        "workload_oidc_issuers": [
            {
                "name": "workload-1",
                "issuer_url": servers[1].base_url,
                "audiences": ["sts.gamja.internal"],
                "allowed_algorithms": ["EdDSA"],
                "enabled": true
            },
            {
                "name": "workload-hot",
                "issuer_url": hot_server.base_url,
                "audiences": ["sts.hot.internal"],
                "allowed_algorithms": ["EdDSA"],
                "enabled": true
            }
        ]
    }))
    .unwrap();
    let built = settings.to_auth_config()?;

    let next_state = ExternalAuthState {
        oidc: None,
        saml: None,
        scim: auth::ScimConfig::new(),
        admin_claim: None,
        workload_oidc: built.workload_oidc,
    };
    authority.reload_external_auth(next_state).await?;
    assert_eq!(authority.jwks_cache_stats().await, (0, 0));

    // Removed workload-2 is immediately denied.
    let removed_tok = sign_eddsa(
        &keys[2].1,
        &keys[2].0,
        &json!({
            "iss": servers[2].base_url,
            "sub": "sub-2",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    assert!(matches!(
        authority.verify_identity(&removed_tok).await,
        Err(Error::Unauthorized)
    ));

    // Retained workload-1 and newly reloaded workload-hot both verify cleanly.
    let retained_tok = sign_eddsa(
        &keys[1].1,
        &keys[1].0,
        &json!({
            "iss": servers[1].base_url,
            "sub": "sub-1",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    assert_eq!(
        authority.verify_identity(&retained_tok).await?.subject,
        "sub-1"
    );

    let hot_tok = sign_eddsa(
        &new_key,
        "hot-kid",
        &json!({
            "iss": hot_server.base_url,
            "sub": "hot-sa",
            "aud": "sts.hot.internal",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    assert_eq!(authority.verify_identity(&hot_tok).await?.subject, "hot-sa");

    authority.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn es384_and_shared_issuer_between_primary_and_workload_verify_cleanly() -> Result<()> {
    let (primary_key, primary_jwk) = ed25519_keypair(77, "shared-ed");
    let (es384_der, es384_jwk) = es384_keypair("shared-es384");
    let shared_idp = MockIssuerServer::start(
        |issuer| {
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "code_challenge_methods_supported": ["S256"]
            })
        },
        json!({ "keys": [primary_jwk, es384_jwk] }),
    )
    .await;

    let mut cfg = base_config();
    let mut primary = OidcConfig::new(&shared_idp.base_url, "console-client");
    primary.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.oidc = Some(primary);

    let mut workload = WorkloadOidcConfig::new(
        "same-idp-workloads",
        &shared_idp.base_url,
        vec!["sts.gamja.internal".into()],
    );
    workload.allowed_algorithms = vec![JwtAlgorithm::ES384];
    cfg.workload_oidc = vec![workload];

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let now = now_secs();

    let sso_tok = sign_eddsa(
        &primary_key,
        "shared-ed",
        &json!({
            "iss": shared_idp.base_url,
            "sub": "human-user",
            "aud": "console-client",
            "iat": now - 5,
            "exp": now + 600,
        }),
    );
    assert_eq!(
        authority.verify_identity(&sso_tok).await?.subject,
        "human-user"
    );

    let wl_tok = sign_es384(
        &es384_der,
        "shared-es384",
        &json!({
            "iss": shared_idp.base_url,
            "sub": "system:serviceaccount:shared:runner",
            "aud": "sts.gamja.internal",
            "iat": now - 5,
            "exp": now + 600,
            "kubernetes.io": {
                "namespace": "shared",
                "serviceaccount": { "name": "runner" },
                "pod": { "name": "runner-0" }
            }
        }),
    );
    let wl_id = authority.verify_identity(&wl_tok).await?;
    assert_eq!(wl_id.subject, "system:serviceaccount:shared:runner");
    assert_eq!(
        wl_id.claims.get("k8s_namespace"),
        Some(&vec!["shared".to_owned()])
    );
    assert_eq!(
        wl_id.claims.get("k8s_service_account"),
        Some(&vec!["runner".to_owned()])
    );
    assert_eq!(
        wl_id.claims.get("k8s_pod"),
        Some(&vec!["runner-0".to_owned()])
    );

    authority.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}
