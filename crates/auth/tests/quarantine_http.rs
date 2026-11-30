#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use auth::{
    Authority, Config, Mapping, OidcConfig,
    http::console::{ConsoleAsset, ConsoleUi},
    oidc::JwtAlgorithm,
    user::storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore,
    containers::{Container, Create, Directory as ContainerDirectory, Kind},
    security_shield::{QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal},
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use model::{ChunkId, DatasetId, Error, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    future::Future,
    io::{Read, Write},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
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

struct MockConsole;
impl ConsoleUi for MockConsole {
    fn asset(&self, _path: &str) -> Option<ConsoleAsset> {
        None
    }
    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Ok(b"{}".to_vec()) })
    }
    fn command(
        &self,
        _body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Ok(b"{}".to_vec()) })
    }
}

struct MockFiles;
impl Storage for MockFiles {
    fn shares(&self) -> Vec<Share> {
        vec![Share {
            id: "share-a".into(),
            name: "share-a".into(),
            host: "localhost".into(),
            port: 2049,
            export_path: "/".into(),
            read_only: false,
        }]
    }
    fn list(
        &self,
        _share: &str,
        _path: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<Directory> {
        Ok(Directory {
            version: "1".into(),
            entries: Vec::new(),
            next_cursor: None,
        })
    }
    fn stat(&self, _share: &str, _path: &str) -> Result<Node> {
        Ok(Node {
            name: String::new(),
            kind: "directory".into(),
            size: 0,
            modified_unix_seconds: 1700000000,
            mode: 0o755,
            uid: 1000,
            gid: 1000,
            version: "1".into(),
        })
    }
    fn mkdir(&self, _share: &str, _path: &str) -> Result<()> {
        Ok(())
    }
    fn upload(&self, _share: &str, path: &str, _input: &mut dyn Read) -> Result<Node> {
        Ok(Node {
            name: path.to_owned(),
            kind: "file".into(),
            size: 0,
            modified_unix_seconds: 1700000000,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            version: "2".into(),
        })
    }
    fn replace(
        &self,
        _share: &str,
        path: &str,
        _expected_version: &str,
        _input: &mut dyn Read,
        _content_type: &str,
    ) -> Result<Node> {
        self.upload("", path, &mut std::io::empty())
    }
    fn download(
        &self,
        _share: &str,
        _path: &str,
        _expected_version: &str,
        _output: &mut dyn Write,
    ) -> Result<()> {
        Ok(())
    }
    fn delete(&self, _share: &str, _path: &str, _expected_version: &str) -> Result<()> {
        Ok(())
    }
    fn copy(
        &self,
        _share: &str,
        _source: &str,
        _expected_version: &str,
        _destination_share: &str,
        destination: &str,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Node> {
        self.upload("", destination, &mut std::io::empty())
    }
    fn move_item(
        &self,
        _share: &str,
        _source: &str,
        _expected_version: &str,
        _destination_share: &str,
        _destination: &str,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<MoveOutcome> {
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}

struct MockContainers;
impl ContainerDirectory for MockContainers {
    fn containers(&self, _kind: Kind) -> Result<Vec<Container>> {
        Ok(Vec::new())
    }
    fn create(&self, request: Create) -> Result<Container> {
        Ok(Container {
            id: request.name.clone(),
            name: request.name,
            kind: request.kind,
            dataset: 1,
            revision: 1,
            slot: 0,
            read_only: request.read_only,
        })
    }
    fn delete(&self, _kind: Kind, _name: &str, _revision: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

struct Idp {
    issuer: String,
    key: SigningKey,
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
        let key = SigningKey::from_bytes(&[31; 32]);
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "test-key",
                "alg": "EdDSA",
                "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
            }]
        });
        let flow = Arc::new(Mutex::new(None::<(String, String)>));
        let server_issuer = issuer.clone();
        let server_flow = flow.clone();
        let server_key = key.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let issuer = server_issuer.clone();
                let jwks = jwks.clone();
                let flow = server_flow.clone();
                let key = server_key.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let issuer = issuer.clone();
                        let jwks = jwks.clone();
                        let flow = flow.clone();
                        let key = key.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let reply = if path == "/.well-known/openid-configuration" {
                                json!({
                                    "issuer": issuer,
                                    "authorization_endpoint": format!("{issuer}/authorize"),
                                    "token_endpoint": format!("{issuer}/token"),
                                    "jwks_uri": format!("{issuer}/jwks"),
                                    "code_challenge_methods_supported": ["S256"]
                                })
                            } else if path == "/jwks" {
                                jwks
                            } else if path == "/token" {
                                let body = request.into_body().collect().await.unwrap().to_bytes();
                                let fields: BTreeMap<_, _> =
                                    url::form_urlencoded::parse(&body).into_owned().collect();
                                let (nonce, challenge) = flow.lock().unwrap().take().unwrap();
                                assert_eq!(
                                    URL_SAFE_NO_PAD.encode(Sha256::digest(
                                        fields.get("code_verifier").unwrap().as_bytes()
                                    )),
                                    challenge
                                );
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap()
                                    .as_secs();
                                let exp = now + 600;
                                let mut header = Header::new(Algorithm::EdDSA);
                                header.kid = Some("test-key".into());
                                let der = key.to_pkcs8_der().unwrap();
                                let id_token = encode(
                                    &header,
                                    &json!({
                                        "iss": issuer,
                                        "sub": "mallory",
                                        "aud": "gamja-console",
                                        "iat": now.saturating_sub(1),
                                        "exp": exp,
                                        "nonce": nonce,
                                        "groups": ["devs"]
                                    }),
                                    &EncodingKey::from_ed_der(der.as_bytes()),
                                )
                                .unwrap();
                                json!({ "id_token": id_token })
                            } else {
                                json!({ "ok": true })
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(reply.to_string()),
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
            flow,
            task,
        }
    }

    fn sign_jwt(&self, sub: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let exp = now + 600;
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-key".into());
        let der = self.key.to_pkcs8_der().unwrap();
        encode(
            &header,
            &json!({
                "iss": self.issuer,
                "sub": sub,
                "aud": "gamja-console",
                "iat": now.saturating_sub(1),
                "exp": exp,
                "groups": ["devs"]
            }),
            &EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
}

#[tokio::test]
async fn wait_free_arcswap_quarantine_blocks_writes_and_sts_with_403_and_allows_unquarantine()
-> Result<()> {
    let idp = Idp::start().await;
    let role_arn = "arn:aws:iam::gamja:role/dev-rw".to_owned();
    let policy_json = r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");

    let mut oidc = OidcConfig::new(&idp.issuer, "gamja-console");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];

    let mut cfg = Config::new(&origin)?;
    cfg.allow_insecure_loopback = true;
    cfg.oidc = Some(oidc);
    cfg.console = Some(Arc::new(MockConsole));
    cfg.user_files = Some(Arc::new(MockFiles));
    cfg.containers = Some(Arc::new(MockContainers));
    cfg.rbac = Some(Arc::new(
        auth::rbac::Policy::new(auth::rbac::Settings {
            scopes: vec!["groups".into()],
            default_role: None,
            policy_csv: concat!(
                "g, groups:devs, role:dev\n",
                "p, role:dev, shares, get, *, allow\n",
                "p, role:dev, files, *, *, allow\n",
                "p, role:dev, buckets, *, *, allow\n",
                "p, role:dev, objects, *, *, allow",
            )
            .into(),
        })
        .unwrap(),
    ));
    cfg.initial_mappings = vec![Mapping {
        role_arn: role_arn.clone(),
        issuer: idp.issuer.clone(),
        subjects_any: vec!["mallory".into()],
        groups_any: Vec::new(),
        roles_any: Vec::new(),
        allow_any_authenticated: false,
        console_admin: false,
        enabled: true,
        policy_json: policy_json.into(),
        trusted_principals: Vec::new(),
        external_id: None,
    }];

    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let server = authority.clone().serve(addr).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Establish console session for `mallory` via OIDC callback.
    let start_resp = client
        .get(format!("{origin}/auth/oidc/start"))
        .send()
        .await
        .unwrap();
    let pending_cookie = start_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let loc = start_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let loc_url = url::Url::parse(loc).unwrap();
    let state = loc_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let nonce = loc_url
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .unwrap()
        .1
        .into_owned();
    let challenge = loc_url
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .unwrap()
        .1
        .into_owned();
    *idp.flow.lock().unwrap() = Some((nonce, challenge));

    let cb_resp = client
        .get(format!("{origin}/auth/oidc/callback?state={state}&code=ok"))
        .header("cookie", &pending_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), 200);
    let session_cookie = cb_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session_json: Value = cb_resp.json().await.unwrap();
    let csrf = session_json["csrf_token"].as_str().unwrap().to_owned();

    // 2. Before quarantine: STS AssumeRoleWithWebIdentity succeeds and SigV4 SigningSession allows PutObject.
    let jwt = idp.sign_jwt("mallory");
    let sts_resp = client
        .post(format!("{origin}/"))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn.as_str()),
            ("RoleSessionName", "sess-1"),
            ("WebIdentityToken", jwt.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sts_resp.status(), 200);
    let sts_xml = sts_resp.text().await.unwrap();
    let ak_start = sts_xml.find("<AccessKeyId>").unwrap() + "<AccessKeyId>".len();
    let ak_end = sts_xml.find("</AccessKeyId>").unwrap();
    let access_key = &sts_xml[ak_start..ak_end];
    let signing_session = authority.signing_session(access_key).await?.unwrap();
    assert!(signing_session.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

    let mkdir_before = client
        .post(format!("{origin}/console/api/user/files/mkdir"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "share": "share-a", "path": "pre-clean" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_before.status(), 200);

    // 3. Quarantine `mallory` wait-free via ArcSwap.
    authority.quarantine_principal(QuarantinedPrincipal {
        principal_id: "mallory".into(),
        reason: "ransomware suspected".into(),
        incident_id: "inc-000042".into(),
        worm_lock_id: Some("worm-42".into()),
        quarantined_at_ms: 2_000_000,
        quarantined_by: "native-decision-engine".into(),
    })?;
    assert!(authority.is_quarantined("mallory"));
    assert_eq!(authority.list_quarantined().len(), 1);

    // 4. Existing SigV4 SigningSession immediately rejects writes while allowing read inspection.
    assert!(signing_session.is_quarantined());
    assert!(!signing_session.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
    assert!(!signing_session.allows("s3:DeleteObject", "arn:aws:s3:::finance/doc.csv")?);
    assert!(signing_session.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);
    assert!(signing_session.allows("s3:ListBucket", "arn:aws:s3:::finance")?);
    assert!(
        authority
            .check_sigv4_allowed("mallory", "s3:PutObject")
            .is_err()
    );
    assert!(
        authority
            .check_sigv4_allowed("mallory", "s3:GetObject")
            .is_ok()
    );

    // 5. STS issuance returns 403 Forbidden with quarantine message.
    let sts_blocked = client
        .post(format!("{origin}/"))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn.as_str()),
            ("RoleSessionName", "sess-2"),
            ("WebIdentityToken", jwt.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sts_blocked.status(), 403);
    assert!(
        sts_blocked
            .text()
            .await
            .unwrap()
            .contains(QUARANTINED_PRINCIPAL_MESSAGE)
    );

    // 6. User file/container mutations return 403 Forbidden with exact quarantine message,
    //    while read-only file listing remains controllable.
    let mkdir_blocked = client
        .post(format!("{origin}/console/api/user/files/mkdir"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "share": "share-a", "path": "evil" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_blocked.status(), 403);
    assert_eq!(
        mkdir_blocked.text().await.unwrap(),
        QUARANTINED_PRINCIPAL_MESSAGE
    );

    let container_blocked = client
        .post(format!("{origin}/console/api/user/containers"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "operation": "create", "kind": "bucket", "name": "evil-bkt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(container_blocked.status(), 403);
    assert_eq!(
        container_blocked.text().await.unwrap(),
        QUARANTINED_PRINCIPAL_MESSAGE
    );

    let list_allowed = client
        .post(format!("{origin}/console/api/user/files/list"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "share": "share-a", "path": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(list_allowed.status(), 200);

    // Toggling block_reads immediately blocks reads as well.
    authority.set_quarantine_block_reads(true);
    assert!(!signing_session.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);
    let list_blocked = client
        .post(format!("{origin}/console/api/user/files/list"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "share": "share-a", "path": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(list_blocked.status(), 403);

    // 7. Unquarantining restores write & STS capability immediately.
    assert!(authority.unquarantine_principal("mallory").is_some());
    assert!(!authority.is_quarantined("mallory"));
    assert!(signing_session.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

    let mkdir_restored = client
        .post(format!("{origin}/console/api/user/files/mkdir"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({ "share": "share-a", "path": "clean-dir" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_restored.status(), 200);

    server.shutdown().await?;
    Ok(())
}
