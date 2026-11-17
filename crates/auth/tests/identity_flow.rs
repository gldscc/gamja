use auth::{Authority, Config, Mapping, OidcConfig, oidc::JwtAlgorithm};
#[path = "identity_flow/files.rs"]
mod files_http;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{ChunkId, Error, Result};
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
            .filter(|key| key.starts_with(prefix) && after.is_none_or(|after| key.as_str() > after))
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
                StateCondition::Revision(revision) => {
                    current.is_some_and(|value| ChunkId::from_bytes(value) == revision)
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
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
struct Idp {
    issuer: String,
    key: SigningKey,
    jwks: Arc<Mutex<Value>>,
    requests: Arc<AtomicUsize>,
    failures: Arc<AtomicUsize>,
    flow: Arc<Mutex<Option<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Idp {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Idp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[23; 32]);
        let jwks = Arc::new(Mutex::new(
            json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test-key","alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]}),
        ));
        let requests = Arc::new(AtomicUsize::new(0));
        let failures = Arc::new(AtomicUsize::new(0));
        let server_failures = failures.clone();
        let flow = Arc::new(Mutex::new(None::<(String, String)>));
        let (server_issuer, server_jwks, server_requests, server_flow, server_key) = (
            issuer.clone(),
            jwks.clone(),
            requests.clone(),
            flow.clone(),
            key.clone(),
        );
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (issuer, jwks, requests, flow, key) = (
                    server_issuer.clone(),
                    server_jwks.clone(),
                    server_requests.clone(),
                    server_flow.clone(),
                    server_key.clone(),
                );
                let failures = server_failures.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let (issuer, jwks, requests, flow, key) = (
                            issuer.clone(),
                            jwks.clone(),
                            requests.clone(),
                            flow.clone(),
                            key.clone(),
                        );
                        let failures = failures.clone();
                        async move {
                            if request.uri().path() == "/jwks"
                                && failures
                                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                                        n.checked_sub(1)
                                    })
                                    .is_ok()
                            {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(503)
                                        .body(Full::new(Bytes::from_static(
                                            b"temporary IdP outage",
                                        )))
                                        .unwrap(),
                                );
                            }
                            let body = match request.uri().path() {
                                "/.well-known/openid-configuration" => {
                                    json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":format!("{issuer}/token"),"jwks_uri":format!("{issuer}/jwks"),"code_challenge_methods_supported":["S256"]})
                                }
                                "/jwks" => {
                                    requests.fetch_add(1, Ordering::SeqCst);
                                    jwks.lock().unwrap().clone()
                                }
                                "/token" => {
                                    let body =
                                        request.into_body().collect().await.unwrap().to_bytes();
                                    let fields: BTreeMap<_, _> =
                                        url::form_urlencoded::parse(&body).into_owned().collect();
                                    let (nonce, challenge) = flow.lock().unwrap().take().unwrap();
                                    use sha2::{Digest, Sha256};
                                    assert_eq!(
                                        URL_SAFE_NO_PAD.encode(Sha256::digest(
                                            fields.get("code_verifier").unwrap().as_bytes()
                                        )),
                                        challenge
                                    );
                                    let mut claims = claims(&issuer);
                                    claims["nonce"] = nonce.into();
                                    json!({"id_token":sign(&key,&claims,"test-key")})
                                }
                                _ => json!({}),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(body.to_string()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            issuer,
            key,
            jwks,
            requests,
            failures,
            flow,
            task,
        }
    }
    fn token(&self) -> String {
        sign(&self.key, &claims(&self.issuer), "test-key")
    }
    fn config(&self) -> Config {
        let mut config = Config::new("http://127.0.0.1:33333").unwrap();
        config.allow_insecure_loopback = true;
        let mut oidc = OidcConfig::new(&self.issuer, "console");
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        config.oidc = Some(oidc);
        config.initial_mappings = vec![mapping(&self.issuer)];
        config
    }
}
fn claims(issuer: &str) -> Value {
    json!({"iss":issuer,"sub":"person-stable","aud":"console","iat":seconds()-1,"exp":seconds()+600,"groups":["operators"]})
}
fn sign(key: &SigningKey, claims: &Value, kid: &str) -> String {
    let der = key.to_pkcs8_der().unwrap();
    let mut header = jsonwebtoken::Header::new(JwtAlgorithm::EdDSA);
    header.kid = Some(kid.into());
    jsonwebtoken::encode(
        &header,
        claims,
        &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
    )
    .unwrap()
}
fn mapping(issuer: &str) -> Mapping {
    Mapping{role_arn:"arn:aws:iam::123456789012:role/storage".into(),issuer:issuer.into(),subjects_any:vec![],groups_any:vec!["operators".into()],roles_any:vec![],allow_any_authenticated:false,console_admin:true,enabled:true,policy_json:json!({"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}).to_string()}
}

#[tokio::test]
async fn cryptographic_oidc_pkce_sts_persistence_revocation_and_http() {
    let idp = Idp::start().await;
    let state = Arc::new(Memory::default());
    let authority = Authority::new(state.clone(), idp.config()).await.unwrap();
    let login = authority.oidc_start().await.unwrap();
    let url = url::Url::parse(&login.authorization_url).unwrap();
    let fields: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    *idp.flow.lock().unwrap() = Some((fields["nonce"].clone(), fields["code_challenge"].clone()));
    assert!(
        authority
            .oidc_callback(&fields["state"], "code", "wrong-browser")
            .await
            .is_err()
    );
    let session = authority
        .oidc_callback(&fields["state"], "code", &login.pending_cookie)
        .await
        .unwrap();
    assert!(
        authority
            .oidc_callback(&fields["state"], "code", &login.pending_cookie)
            .await
            .is_err()
    );
    let credential = authority
        .assume_role_with_web_identity(
            &idp.token(),
            &mapping(&idp.issuer).role_arn,
            "client-session",
            900,
        )
        .await
        .unwrap();
    assert!(
        authority
            .authorize(
                &credential.access_key_id,
                Some(&credential.session_token),
                "s3:GetObject",
                "arn:aws:s3:::data/file"
            )
            .await
            .unwrap()
    );
    assert!(
        !authority
            .authorize(
                &credential.access_key_id,
                None,
                "s3:GetObject",
                "arn:aws:s3:::data/file"
            )
            .await
            .unwrap()
    );
    assert!(
        !authority
            .authorize(
                &credential.access_key_id,
                Some("wrong"),
                "s3:GetObject",
                "arn:aws:s3:::data/file"
            )
            .await
            .unwrap()
    );
    assert!(
        !authority
            .authorize(
                &credential.access_key_id,
                Some(&credential.session_token),
                "s3:DeleteObject",
                "arn:aws:s3:::data/file"
            )
            .await
            .unwrap()
    );
    assert!(
        !authority
            .authorize(
                &credential.access_key_id,
                Some(&credential.session_token),
                "s3:GetObject",
                "arn:aws:s3:::other/file"
            )
            .await
            .unwrap()
    );
    let restored = Authority::new(state, idp.config()).await.unwrap();
    let signing = restored
        .lookup(&credential.access_key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(signing.secret_key, credential.secret_access_key);
    assert_eq!(signing.principal, credential.principal);
    assert!(
        restored
            .revoke(&session.cookie, "bad-csrf", &credential.access_key_id)
            .await
            .is_err()
    );
    restored
        .revoke(
            &session.cookie,
            &session.csrf_token,
            &credential.access_key_id,
        )
        .await
        .unwrap();
    assert!(
        restored
            .lookup(&credential.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    let server = restored
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let response = reqwest::Client::new()
        .post(format!("http://{}/sts", server.local_addr()))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", &mapping(&idp.issuer).role_arn),
            ("RoleSessionName", "http-client"),
            ("WebIdentityToken", &idp.token()),
            ("DurationSeconds", "900"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let xml = response.text().await.unwrap();
    assert!(xml.contains("<SessionToken>"));
    assert!(xml.contains("<Expiration>20"));
    let response = reqwest::Client::new()
        .post(format!("http://{}/auth/admin/disable", server.local_addr()))
        .header("content-type", "application/json")
        .body(json!({"disabled":true}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn jwt_rejects_wrong_claims_algorithms_keys_and_denies_unmapped_subjects() {
    let idp = Idp::start().await;
    let authority = Authority::new(Arc::new(Memory::default()), idp.config())
        .await
        .unwrap();
    authority.verify_identity(&idp.token()).await.unwrap();
    for (field, value) in [
        ("iss", json!("https://wrong")),
        ("aud", json!("other")),
        ("exp", json!(seconds() - 1)),
        ("iat", json!(seconds() + 20)),
        ("nbf", json!(seconds() + 20)),
        ("azp", json!("other")),
    ] {
        let mut invalid = claims(&idp.issuer);
        invalid[field] = value;
        assert!(
            authority
                .verify_identity(&sign(&idp.key, &invalid, "test-key"))
                .await
                .is_err(),
            "{field}"
        );
    }
    let wrong = SigningKey::from_bytes(&[42; 32]);
    assert!(
        authority
            .verify_identity(&sign(&wrong, &claims(&idp.issuer), "test-key"))
            .await
            .is_err()
    );
    let mut header = jsonwebtoken::Header::new(JwtAlgorithm::HS256);
    header.kid = Some("test-key".into());
    let forged = jsonwebtoken::encode(
        &header,
        &claims(&idp.issuer),
        &jsonwebtoken::EncodingKey::from_secret(b"not-an-idp-key").unwrap(),
    )
    .unwrap();
    assert!(authority.verify_identity(&forged).await.is_err());
    let mut unauthorized = claims(&idp.issuer);
    unauthorized["groups"] = json!(["visitors"]);
    assert!(
        authority
            .assume_role_with_web_identity(
                &sign(&idp.key, &unauthorized, "test-key"),
                &mapping(&idp.issuer).role_arn,
                "session",
                900
            )
            .await
            .is_err()
    );
    assert!(
        authority
            .assume_role_with_web_identity(
                &idp.token(),
                "arn:aws:iam::123456789012:role/other",
                "session",
                900
            )
            .await
            .is_err()
    );
    for _ in 0..8 {
        assert!(
            authority
                .verify_identity(&sign(&idp.key, &claims(&idp.issuer), "random-kid"))
                .await
                .is_err()
        );
    }
    assert_eq!(idp.requests.load(Ordering::SeqCst), 1);
    assert_eq!(authority.jwks_cache_stats().await.0, 1);
}

#[tokio::test]
async fn admin_is_single_persisted_disabled_rate_limited_and_memory_reserved() {
    let state = Arc::new(Memory::default());
    let live = Arc::new(AtomicUsize::new(0));
    struct Lease(Arc<AtomicUsize>);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let mut config = Config::new("http://127.0.0.1:33333").unwrap();
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "a-strong-bootstrap-password".into(),
    ));
    let tracker = live.clone();
    config.memory_reserve = Some(Arc::new(move |bytes| {
        assert!(bytes >= 19 * 1024 * 1024);
        assert_eq!(tracker.fetch_add(1, Ordering::SeqCst), 0);
        Ok(Box::new(Lease(tracker.clone())))
    }));
    let authority = Authority::new(state.clone(), config).await.unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    let raw = state.load("auth/v1/admin").unwrap().unwrap();
    let encoded = std::str::from_utf8(&raw).unwrap();
    assert!(encoded.contains("argon2id"));
    assert!(!encoded.contains("a-strong-bootstrap-password"));
    let ip = "127.0.0.1".parse().unwrap();
    assert!(
        authority
            .local_login(
                ip,
                "someone",
                zeroize::Zeroizing::new("a-strong-bootstrap-password".into())
            )
            .await
            .is_err()
    );
    let session = authority
        .local_login(
            ip,
            "admin",
            zeroize::Zeroizing::new("a-strong-bootstrap-password".into()),
        )
        .await
        .unwrap();
    authority
        .set_admin_disabled(&session.cookie, &session.csrf_token, true)
        .await
        .unwrap();
    assert!(authority.console_session(&session.cookie).await.is_err());
    let mut config = Config::new("http://127.0.0.1:33333").unwrap();
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("another-bootstrap-password".into()));
    let restored = Authority::new(state, config).await.unwrap();
    assert!(restored.status().await.unwrap().local_admin_disabled);
    for _ in 0..5 {
        assert!(
            restored
                .local_login(
                    ip,
                    "admin",
                    zeroize::Zeroizing::new("another-bootstrap-password".into())
                )
                .await
                .is_err()
        );
    }
    assert!(matches!(
        restored
            .local_login(
                ip,
                "admin",
                zeroize::Zeroizing::new("another-bootstrap-password".into())
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));
}

#[tokio::test]
async fn jwks_rejects_unbounded_keysets_and_remote_http_requires_explicit_tls() {
    let idp = Idp::start().await;
    let key = idp.jwks.lock().unwrap()["keys"][0].clone();
    *idp.jwks.lock().unwrap() = json!({"keys":vec![key;17]});
    let authority = Authority::new(Arc::new(Memory::default()), idp.config())
        .await
        .unwrap();
    assert!(authority.verify_identity(&idp.token()).await.is_err());
    assert_eq!(authority.jwks_cache_stats().await, (0, 0));
    let config = Config::new("http://example.com").unwrap();
    assert!(
        Authority::new(Arc::new(Memory::default()), config)
            .await
            .is_err()
    );
    let mut config = idp.config();
    config.oidc.as_mut().unwrap().cache_ttl = Duration::from_secs(7200);
    assert!(
        Authority::new(Arc::new(Memory::default()), config)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_callbacks_are_one_use_and_mapping_disable_revokes_issued_grants() {
    let idp = Idp::start().await;
    let authority = Authority::new(Arc::new(Memory::default()), idp.config())
        .await
        .unwrap();
    let start = authority.oidc_start().await.unwrap();
    let fields: BTreeMap<_, _> = url::Url::parse(&start.authorization_url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    *idp.flow.lock().unwrap() = Some((fields["nonce"].clone(), fields["code_challenge"].clone()));
    let (first, second) = tokio::join!(
        authority.oidc_callback(&fields["state"], "code", &start.pending_cookie),
        authority.oidc_callback(&fields["state"], "code", &start.pending_cookie)
    );
    assert_ne!(first.is_ok(), second.is_ok());
    let session = first.or(second).unwrap();
    let credential = authority
        .assume_role_with_web_identity(&idp.token(), &mapping(&idp.issuer).role_arn, "client", 900)
        .await
        .unwrap();
    let mut disabled = mapping(&idp.issuer);
    disabled.enabled = false;
    authority
        .upsert_mapping(&session.cookie, &session.csrf_token, disabled)
        .await
        .unwrap();
    assert!(
        authority
            .lookup(&credential.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !authority
            .authorize(
                &credential.access_key_id,
                Some(&credential.session_token),
                "s3:GetObject",
                "arn:aws:s3:::data/a"
            )
            .await
            .unwrap()
    );
    assert!(authority.console_session(&session.cookie).await.is_err());
}

#[tokio::test]
async fn nonce_mismatch_and_token_expiration_do_not_create_sessions_or_valid_credentials() {
    let idp = Idp::start().await;
    let state = Arc::new(Memory::default());
    let authority = Authority::new(state.clone(), idp.config()).await.unwrap();
    let start = authority.oidc_start().await.unwrap();
    let fields: BTreeMap<_, _> = url::Url::parse(&start.authorization_url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    *idp.flow.lock().unwrap() = Some(("wrong-nonce".into(), fields["code_challenge"].clone()));
    assert!(
        authority
            .oidc_callback(&fields["state"], "code", &start.pending_cookie)
            .await
            .is_err()
    );
    assert!(
        state
            .list("auth/v1/session/", None, 128)
            .unwrap()
            .keys
            .is_empty()
    );
    let credential = authority
        .assume_role_with_web_identity(&idp.token(), &mapping(&idp.issuer).role_arn, "client", 900)
        .await
        .unwrap();
    let key = format!("auth/v1/credential/{}", credential.access_key_id);
    let mut record: Value = serde_json::from_slice(&state.load(&key).unwrap().unwrap()).unwrap();
    record["expires"] = json!(seconds() - 1);
    state
        .save(&key, &serde_json::to_vec(&record).unwrap())
        .unwrap();
    assert!(
        authority
            .lookup(&credential.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    authority
        .prune_expired("credential", None, 1)
        .await
        .unwrap();
    assert!(state.load(&key).unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canceled_login_keeps_memory_reservation_inside_actual_argon_worker() {
    let state = Arc::new(Memory::default());
    let mut config = Config::new("http://127.0.0.1:33333").unwrap();
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("long-enough-admin-password".into()));
    let boot = Authority::new(state.clone(), config).await.unwrap();
    drop(boot);
    struct Lease {
        finished: Arc<(Mutex<bool>, std::sync::Condvar)>,
        started: tokio::sync::mpsc::UnboundedSender<std::thread::ThreadId>,
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            let _ = self.started.send(std::thread::current().id());
            let (lock, ready) = &*self.finished;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = ready.wait(done).unwrap();
            }
        }
    }
    let finished = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let reserve_notice = Arc::new(tokio::sync::Notify::new());
    let (notice_tx, mut notice_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut config = Config::new("http://127.0.0.1:33333").unwrap();
    config.allow_insecure_loopback = true;
    let (notice, release) = (reserve_notice.clone(), finished.clone());
    config.memory_reserve = Some(Arc::new(move |_| {
        notice.notify_one();
        Ok(Box::new(Lease {
            finished: release.clone(),
            started: notice_tx.clone(),
        }))
    }));
    let authority = Authority::new(state, config).await.unwrap();
    let client = authority.clone();
    let login = tokio::spawn(async move {
        client
            .local_login(
                "127.0.0.1".parse().unwrap(),
                "admin",
                zeroize::Zeroizing::new("long-enough-admin-password".into()),
            )
            .await
    });
    reserve_notice.notified().await;
    login.abort();
    let _ = login.await;
    let drop_thread = tokio::time::timeout(Duration::from_secs(5), notice_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(drop_thread, std::thread::current().id());
    let second = authority
        .local_login(
            "127.0.0.2".parse().unwrap(),
            "admin",
            zeroize::Zeroizing::new("long-enough-admin-password".into()),
        )
        .await;
    assert!(matches!(second, Err(Error::ResourceExhausted(_))));
    assert!(authority.quiesce(Duration::from_millis(5)).await.is_err());
    let (lock, ready) = &*finished;
    *lock.lock().unwrap() = true;
    ready.notify_all();
    authority.quiesce(Duration::from_secs(5)).await.unwrap();
    assert!(authority.status().await.is_err());
}

#[tokio::test]
async fn http_local_admin_cookie_requires_origin_and_csrf_for_mutation() {
    let mut config = Config::new("http://127.0.0.1:33333").unwrap();
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("http-admin-strong-password".into()));
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let origin = "http://127.0.0.1:33333";
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{base}/auth/local/login"))
        .header("origin", origin)
        .header("content-type", "application/json")
        .body(json!({"username":"admin","password":"http-admin-strong-password"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let cookie = response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    let session: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    let response = client
        .post(format!("{base}/auth/admin/disable"))
        .header("origin", origin)
        .header("cookie", cookie.split(';').next().unwrap())
        .body("{\"disabled\":true}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    let response = client
        .post(format!("{base}/auth/admin/disable"))
        .header("origin", origin)
        .header("cookie", cookie.split(';').next().unwrap())
        .header("x-csrf-token", session["csrf_token"].as_str().unwrap())
        .body("{\"disabled\":true}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert!(authority.status().await.unwrap().local_admin_disabled);
    let response = client
        .post(format!("{base}/sts"))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("Policy", "{}"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("<Code>ValidationError</Code>")
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn transient_jwks_outage_is_not_an_access_denial_and_does_not_poison_refresh_cooldown() {
    let idp = Idp::start().await;
    idp.failures.store(1, Ordering::SeqCst);
    let mut config = idp.config();
    config.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(40);
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let token = idp.token();
    let first = authority.verify_identity(&token).await.unwrap_err();
    assert!(
        matches!(first, Error::Backend(_)),
        "upstream failure must not become403: {first}"
    );
    assert!(matches!(
        authority.verify_identity(&token).await.unwrap_err(),
        Error::Backend(_)
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        authority.verify_identity(&token).await.unwrap().subject,
        "person-stable"
    );
    let mut invalid = claims(&idp.issuer);
    invalid["aud"] = "wrong-audience".into();
    assert!(matches!(
        authority
            .verify_identity(&sign(&idp.key, &invalid, "test-key"))
            .await
            .unwrap_err(),
        Error::Unauthorized
    ));
}

#[tokio::test]
async fn sts_reports_provider_outage_as503_and_keeps_invalid_tokens403() {
    let idp = Idp::start().await;
    idp.failures.store(1, Ordering::SeqCst);
    let mut config = idp.config();
    config.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(40);
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let token = idp.token();
    let post = |token: String| {
        client
            .post(format!("http://{}/sts", server.local_addr()))
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", mapping(&idp.issuer).role_arn.as_str()),
                ("RoleSessionName", "test"),
                ("DurationSeconds", "900"),
                ("WebIdentityToken", token.as_str()),
            ])
    };
    assert_eq!(post(token.clone()).send().await.unwrap().status(), 503);
    assert_eq!(post(token.clone()).send().await.unwrap().status(), 503);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(post(token).send().await.unwrap().status(), 200);
    let mut invalid = claims(&idp.issuer);
    invalid["aud"] = "wrong".into();
    assert_eq!(
        post(sign(&idp.key, &invalid, "test-key"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}

struct CatalogFixture {
    calls: Arc<AtomicUsize>,
}
impl auth::user::Catalog for CatalogFixture {
    fn buckets(&self) -> Vec<String> {
        vec!["data".into(), "private".into()]
    }
    fn list(
        &self,
        _bucket: &str,
        prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<auth::user::Page> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(auth::user::Page {
            objects: vec![auth::user::Entry {
                key: format!("{prefix}file.bin"),
                size: 4,
                modified_unix_seconds: Some(1700000000),
                version: None,
                content_hash: None,
            }],
            next_cursor: None,
        })
    }
}
struct ShellFixture;
impl auth::http::console::ConsoleUi for ShellFixture {
    fn asset(&self, _: &str) -> Option<auth::http::console::ConsoleAsset> {
        None
    }
    fn snapshot(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Ok(b"{}".to_vec()) })
    }
}
#[tokio::test]
async fn ordinary_oidc_sessions_can_browse_own_catalog_but_admin_access_is_checked_on_server() {
    let idp = Idp::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = idp.config();
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "local-admin-only-test-password".into(),
    ));
    config.console = Some(Arc::new(ShellFixture));
    config.user_catalog = Some(Arc::new(CatalogFixture {
        calls: calls.clone(),
    }));
    let mut ordinary = mapping(&idp.issuer);
    ordinary.console_admin = false;
    ordinary.policy_json=json!({"Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}).to_string();
    config.initial_mappings = vec![ordinary.clone()];
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let start = authority.oidc_start().await.unwrap();
    let url = url::Url::parse(&start.authorization_url).unwrap();
    let fields: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    *idp.flow.lock().unwrap() = Some((fields["nonce"].clone(), fields["code_challenge"].clone()));
    let session = authority
        .oidc_callback(&fields["state"], "code", &start.pending_cookie)
        .await
        .unwrap();
    assert!(!session.is_admin);
    assert_eq!(session.principal, "person-stable");
    assert!(authority.console_session(&session.cookie).await.is_err());
    assert!(
        authority
            .authorize_session(
                &session.cookie,
                "s3:GetObject",
                "arn:aws:s3:::data/file.bin"
            )
            .await
            .unwrap()
    );
    assert!(
        !authority
            .authorize_session(
                &session.cookie,
                "s3:DeleteObject",
                "arn:aws:s3:::data/file.bin"
            )
            .await
            .unwrap()
    );
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let origin = format!("http://{}", server.local_addr());
    let cookie = format!("gamja_session={}", session.cookie);
    let client = reqwest::Client::new();
    let names = client
        .get(format!("{origin}/console/api/user/catalog"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let names: Value = serde_json::from_str(&names).unwrap();
    assert_eq!(names["buckets"], json!(["data"]));
    let data = client
        .get(format!(
            "{origin}/console/api/user/catalog?bucket=data&prefix=docs%2F"
        ))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(data["objects"][0]["key"], "docs/file.bin");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .get(format!("{origin}/console/api/user/catalog?bucket=private"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .get(format!("{origin}/console/api/snapshot?is_admin=true"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("{origin}/console/api/operations"))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &session.csrf_token)
            .header("Content-Type", "application/json")
            .body(json!({"confirmation":"forged","command":{"operation":"drain"}}).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let admin = authority
        .local_login(
            "127.0.0.1".parse().unwrap(),
            "admin",
            zeroize::Zeroizing::new("local-admin-only-test-password".into()),
        )
        .await
        .unwrap();
    assert!(admin.is_admin);
    ordinary.console_admin = true;
    authority
        .upsert_mapping(&admin.cookie, &admin.csrf_token, ordinary.clone())
        .await
        .unwrap();
    assert!(
        authority
            .user_session(&session.cookie)
            .await
            .unwrap()
            .is_admin
    );
    assert_eq!(
        client
            .get(format!("{origin}/console/api/snapshot"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    ordinary.console_admin = false;
    authority
        .upsert_mapping(&admin.cookie, &admin.csrf_token, ordinary.clone())
        .await
        .unwrap();
    assert!(
        !authority
            .user_session(&session.cookie)
            .await
            .unwrap()
            .is_admin
    );
    assert_eq!(
        client
            .get(format!("{origin}/console/api/snapshot"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    ordinary.enabled = false;
    authority
        .upsert_mapping(&admin.cookie, &admin.csrf_token, ordinary)
        .await
        .unwrap();
    assert!(authority.user_session(&session.cookie).await.is_err());
    authority
        .logout(&session.cookie, &session.csrf_token)
        .await
        .unwrap();
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn malformed_jwks_is_a_provider_error_and_recovers_without_access_denial_cooldown() {
    let idp = Idp::start().await;
    let original = idp.jwks.lock().unwrap().clone();
    *idp.jwks.lock().unwrap() = json!({"keys":[]});
    let mut config = idp.config();
    config.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(30);
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    assert!(matches!(
        authority.verify_identity(&idp.token()).await.unwrap_err(),
        Error::Backend(_)
    ));
    *idp.jwks.lock().unwrap() = original;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(authority.verify_identity(&idp.token()).await.is_ok());
}

struct ScopedCatalog(Arc<AtomicUsize>);
impl auth::user::Catalog for ScopedCatalog {
    fn buckets(&self) -> Vec<String> {
        vec!["data".into(), "private".into()]
    }
    fn list(&self, _: &str, _: &str, after: Option<&str>, _: usize) -> Result<auth::user::Page> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let row = |key: &str| auth::user::Entry {
            key: key.into(),
            size: 4,
            modified_unix_seconds: None,
            version: None,
            content_hash: None,
        };
        Ok(if after.is_none() {
            auth::user::Page {
                objects: vec![
                    row("team/public.txt"),
                    row("team/private/payroll.csv"),
                    row("other/file"),
                ],
                next_cursor: Some("team/private/payroll.csv".into()),
            }
        } else {
            assert_eq!(after, Some("team/private/payroll.csv"));
            auth::user::Page {
                objects: vec![row("team/z.txt")],
                next_cursor: None,
            }
        })
    }
}
struct ScopedConsole(Arc<AtomicUsize>);
impl auth::http::console::ConsoleUi for ScopedConsole {
    fn asset(&self, _: &str) -> Option<auth::http::console::ConsoleAsset> {
        None
    }
    fn snapshot(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async {
            Ok(json!({"volume":{"id":"test-group"},"devices":[{"id":0,"path":"/visible"},{"id":1,"path":"/hidden"}],"management":["analyze","grow","join","restart","replace","remove"],"jobs":[{"detail":"hidden job"}],"candidates":["/hidden-candidate"]}).to_string().into_bytes())
        })
    }
    fn command(
        &self,
        _: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(b"{}".to_vec()) })
    }
}
async fn oidc_session(idp: &Idp, authority: &Authority) -> auth::ConsoleSession {
    let login = authority.oidc_start().await.unwrap();
    let url = url::Url::parse(&login.authorization_url).unwrap();
    let fields: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    *idp.flow.lock().unwrap() = Some((fields["nonce"].clone(), fields["code_challenge"].clone()));
    authority
        .oidc_callback(&fields["state"], "code", &login.pending_cookie)
        .await
        .unwrap()
}
#[tokio::test]
async fn oidc_rbac_filters_resources_and_seals_scope_bound_cursors_before_storage() {
    let idp = Idp::start().await;
    let state = Arc::new(Memory::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let commands = Arc::new(AtomicUsize::new(0));
    let csv = "g, groups:operators, role:viewer\np, role:viewer, admin, access, *, allow\np, role:viewer, system, get, status, allow\np, role:viewer, devices, get, test-group/0, allow\np, role:viewer, buckets, get, data, allow\np, role:viewer, objects, get, data/team/*, allow\np, role:viewer, objects, get, data/team/private/*, deny";
    let configure = |csv: &str| {
        let mut c = idp.config();
        c.initial_mappings.clear();
        c.console_group = Some("test-group".into());
        c.console = Some(Arc::new(ScopedConsole(commands.clone())));
        c.user_catalog = Some(Arc::new(ScopedCatalog(calls.clone())));
        c.rbac = Some(Arc::new(
            auth::rbac::Policy::new(auth::rbac::Settings {
                scopes: vec!["groups".into(), "realm_access.roles".into()],
                default_role: None,
                policy_csv: csv.into(),
            })
            .unwrap(),
        ));
        c
    };
    let authority = Authority::new(state.clone(), configure(csv)).await.unwrap();
    let mut custom = claims(&idp.issuer);
    custom["realm_access"] = json!({"roles":["engineer"]});
    custom["unselected"] = json!("ignored");
    let identity = authority
        .verify_identity(&sign(&idp.key, &custom, "test-key"))
        .await
        .unwrap();
    assert_eq!(identity.claims["realm_access.roles"], vec!["engineer"]);
    assert!(!identity.claims.contains_key("unselected"));
    let session = oidc_session(&idp, &authority).await;
    assert!(session.is_admin);
    assert_eq!(session.role.as_deref(), Some("role:viewer"));
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let origin = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();
    let cookie = format!("gamja_session={}", session.cookie);
    let get = |path: &str| {
        client
            .get(format!("{origin}{path}"))
            .header("Cookie", &cookie)
    };
    let names: Value = get("/console/api/user/catalog")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(names["buckets"], json!(["data"]));
    let post = |csrf: &str, body: Value| {
        client
            .post(format!("{origin}/console/api/user/catalog"))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", csrf)
            .header("Content-Type", "application/json")
            .body(body.to_string())
    };
    let page: Value = post(
        &session.csrf_token,
        json!({"bucket":"data","prefix":"team/"}),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(page["objects"].as_array().unwrap().len(), 1);
    assert_eq!(page["objects"][0]["key"], "team/public.txt");
    let cursor = page["next_cursor"].as_str().unwrap();
    assert!(cursor.starts_with("c1."));
    assert!(!cursor.contains("payroll"));
    assert!(cursor.len() > 5400);
    let next: Value = post(
        &session.csrf_token,
        json!({"bucket":"data","prefix":"team/","after":cursor}),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(next["objects"][0]["key"], "team/z.txt");
    let before = calls.load(Ordering::SeqCst);
    assert_eq!(
        post("wrong", json!({"bucket":"data"}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        post(&session.csrf_token, json!({"bucket":"private"}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        post(
            &session.csrf_token,
            json!({"bucket":"data","after":"raw-key"})
        )
        .send()
        .await
        .unwrap()
        .status(),
        400
    );
    assert_eq!(
        post(
            &session.csrf_token,
            json!({"bucket":"data","prefix":"other/","after":cursor})
        )
        .send()
        .await
        .unwrap()
        .status(),
        400
    );
    let mut tampered = cursor.as_bytes().to_vec();
    tampered[20] = if tampered[20] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        post(
            &session.csrf_token,
            json!({"bucket":"data","prefix":"team/","after":String::from_utf8(tampered).unwrap()})
        )
        .send()
        .await
        .unwrap()
        .status(),
        400
    );
    let other = oidc_session(&idp, &authority).await;
    assert_eq!(
        client
            .post(format!("{origin}/console/api/user/catalog"))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", format!("gamja_session={}", other.cookie))
            .header("X-CSRF-Token", other.csrf_token)
            .json(&json!({"bucket":"data","prefix":"team/","after":cursor}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(calls.load(Ordering::SeqCst), before);
    let snapshot: Value = get("/console/api/snapshot")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snapshot["devices"], json!([{"id":0,"path":"/visible"}]));
    assert_eq!(snapshot["management"], json!([]));
    assert_eq!(snapshot["jobs"], json!([]));
    assert_eq!(snapshot["candidates"], json!([]));
    for op in ["restart", "grow", "replace", "join", "analyze", "remove"] {
        assert_eq!(
            client
                .post(format!("{origin}/console/api/operations"))
                .header("Origin", "http://127.0.0.1:33333")
                .header("Cookie", &cookie)
                .header("X-CSRF-Token", &session.csrf_token)
                .json(&json!({"command":{"operation":op,"device":0},"confirmation":"test-group"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(commands.load(Ordering::SeqCst), 0);
    assert_eq!(get("/auth/rbac").send().await.unwrap().status(), 401);
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
    // Persisted sessions are evaluated against the current policy, not their prior admin flag.
    let revised = format!("{csv}\np, role:viewer, admin, access, *, deny");
    let authority = Authority::new(state, configure(&revised)).await.unwrap();
    assert!(
        !authority
            .user_session(&session.cookie)
            .await
            .unwrap()
            .is_admin
    );
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!(
                "http://{}/console/api/user/catalog",
                server.local_addr()
            ))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &session.csrf_token)
            .json(&json!({"bucket":"data","prefix":"team/","after":cursor}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(calls.load(Ordering::SeqCst), before);
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}

struct FolderCatalog(Arc<AtomicUsize>);
impl auth::user::Catalog for FolderCatalog {
    fn buckets(&self) -> Vec<String> {
        vec!["data".into()]
    }
    fn list(
        &self,
        _: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<auth::user::Page> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut keys: Vec<String> = (0..80)
            .map(|i| format!("docs/{i:04}.txt"))
            .chain([
                "docs0.txt".into(),
                "hidden/payroll.csv".into(),
                "last/z.txt".into(),
            ])
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .collect();
        let next_cursor = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(auth::user::Page {
            objects: keys
                .into_iter()
                .map(|key| auth::user::Entry {
                    key,
                    size: 1,
                    modified_unix_seconds: None,
                    version: None,
                    content_hash: None,
                })
                .collect(),
            next_cursor,
        })
    }
}
#[tokio::test]
async fn folder_pages_preserve_siblings_and_bind_encrypted_cursors_to_listing_mode() {
    let idp = Idp::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = idp.config();
    config.console = Some(Arc::new(ShellFixture));
    config.user_catalog = Some(Arc::new(FolderCatalog(calls.clone())));
    config.rbac=Some(Arc::new(auth::rbac::Policy::new(auth::rbac::Settings{scopes:vec!["groups".into()],default_role:None,policy_csv:"g, groups:operators, role:reader\np, role:reader, buckets, get, data, allow\np, role:reader, objects, get, data/*, allow\np, role:reader, objects, get, data/hidden/*, deny".into()}).unwrap()));
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let url = format!("http://{}/console/api/user/catalog", server.local_addr());
    let client = reqwest::Client::new();
    let post = |body: Value| {
        client
            .post(&url)
            .header("Cookie", format!("gamja_session={}", session.cookie))
            .header("Origin", "http://127.0.0.1:33333")
            .header("X-CSRF-Token", &session.csrf_token)
            .json(&body)
    };
    let first: Value = post(json!({"bucket":"data","folders":true,"limit":1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["prefixes"], json!(["docs/"]));
    assert_eq!(first["objects"], json!([]));
    let cursor = first["next_cursor"].as_str().unwrap();
    let before = calls.load(Ordering::SeqCst);
    assert_eq!(
        post(json!({"bucket":"data","folders":false,"limit":1,"after":cursor}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(calls.load(Ordering::SeqCst), before);
    let second: Value = post(json!({"bucket":"data","folders":true,"limit":1,"after":cursor}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["objects"][0]["key"], "docs0.txt");
    assert_eq!(second["prefixes"], json!([]));
    let third: Value =
        post(json!({"bucket":"data","folders":true,"limit":1,"after":second["next_cursor"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(third["prefixes"], json!(["last/"]));
    assert!(third["next_cursor"].is_null());
    let inside: Value = post(json!({"bucket":"data","folders":true,"prefix":"docs/","limit":20}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inside["objects"].as_array().unwrap().len(), 20);
    assert_eq!(inside["prefixes"], json!([]));
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}

#[path = "identity_flow/registry.rs"]
mod registry_http;
