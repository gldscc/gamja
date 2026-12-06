#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::user::storage::{PropertyStorage, Storage};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{FileProperty, FilesPort},
    state::RecordVisit,
    test_support::MemFiles,
};
use gamja_gw_webdav::{
    RemoteFilesStorage, WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, CatalogServices, FilesServices, MultiplexServices,
    ServerConfig, StateServices, start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-webdav-test-token-32bytes";

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}

#[derive(Default)]
struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for MemState {
    fn load(&self, k: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(k).cloned().map(Bytes::from))
    }
    fn read_inline(&self, v: &mut RecordVisit<'_>) -> Result<()> {
        v(&|k| self.load(k))
    }
    fn save(&self, k: &str, b: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(k.into(), b.into());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
            next_cursor: None,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        if changes
            .iter()
            .any(|c| matches!(c.condition, StateCondition::Missing) && m.contains_key(&c.key))
        {
            return Err(Error::Conflict("exists".into()));
        }
        for c in changes {
            match &c.value {
                Some(v) => m.insert(c.key.clone(), v.clone()),
                None => m.remove(&c.key),
            };
        }
        Ok(())
    }
}

struct MemCatalog(Vec<Container>);
impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
        fn enter(DatasetId) -> Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

#[tokio::test]
async fn webdav_remote_storage_and_gateway_serve_over_remote_agent() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 30,
        revision: 1,
        slot: 1,
        read_only: false,
    };
    let files = Arc::new(
        MemFiles::new(30)
            .with_export_id([0x33; 16])
            .with_write_batch_limit(None),
    );
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(30), files))
        .with_state(
            StateServices::new()
                .with_namespace("webdav-locks", Arc::new(MemState::default()))
                .with_namespace(
                    contracts::state::IDENTITY_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(
                    contracts::state::AUTHZ_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(
                    contracts::state::AUTHZ_RESOURCE_STATE_NS,
                    Arc::new(MemState::default()),
                ),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;

    let pool = AgentPool::direct(
        AgentEndpoint::direct(agent.address()),
        AgentPoolConfig::loopback(AGENT_TOKEN),
    )?;
    let pf = pool.clone();
    let remote = RemoteFilesStorage::new(
        Arc::new(pool.pooled_catalog()),
        Arc::new(move |ds| Arc::new(pf.pooled_files(Some(ds))) as Arc<dyn FilesPort>),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(remote.shares().len(), 1);
    remote.mkdir("docs", "notes")?;
    let up = remote.upload_typed(
        "docs",
        "notes/a.txt",
        &mut Cursor::new(b"webdav-hello".to_vec()),
        "text/plain",
    )?;
    assert_eq!(up.size, 12);
    let mut dl = Vec::new();
    remote.download("docs", "notes/a.txt", &up.version, &mut dl)?;
    assert_eq!(dl, b"webdav-hello");
    let p = FileProperty {
        namespace: "urn:test".into(),
        name: "author".into(),
        value: "gamja".into(),
    };
    let patched = remote.patch_properties("docs", "notes/a.txt", &up.version, &[(true, p)])?;
    assert_eq!(remote.properties("docs", "notes/a.txt")?.len(), 1);
    remote.delete("docs", "notes/a.txt", &patched.version)?;

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        bind: lo,
        metrics_bind: Some(lo),
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..WebdavGatewayConfig::default()
    })
    .await?;

    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().unwrap(), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let req = transport::http_client::HttpRequest::new(
        transport::http_client::Method::from_bytes(b"PROPFIND").unwrap(),
        format!("http://{}/dav/docs/", gw.webdav_addr()),
    );
    let res = client.send(req).await.unwrap();
    assert!(res.status == 401 && res.headers.contains_key("www-authenticate"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn webdav_gateway_role_first_jwt_isolates_tenant_shares_via_principal_tag() -> Result<()> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k1",
            "alg": "EdDSA",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        }]
    })
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let iss_c = issuer.clone();
    let jwks_c = jwks;
    let oidc_task = tokio::spawn(async move {
        loop {
            let (mut s, _) = streaming::net::accept_resilient(&listener).await;
            let (iss, jwks) = (iss_c.clone(), jwks_c.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (st, body) = match path {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        serde_json::json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/auth"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                            "code_challenge_methods_supported": ["S256"],
                        })
                        .to_string(),
                    ),
                    "/jwks" => ("200 OK", jwks),
                    _ => ("404 Not Found", "{}".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let acme_share = Container {
        kind: ContainerKind::Share,
        name: "acme".into(),
        id: "acme".into(),
        dataset: 40,
        revision: 1,
        slot: 1,
        read_only: false,
    };
    let beta_share = Container {
        kind: ContainerKind::Share,
        name: "beta".into(),
        id: "beta".into(),
        dataset: 41,
        revision: 1,
        slot: 1,
        read_only: false,
    };
    let svcs = MultiplexServices::default()
        .with_files(
            FilesServices::new()
                .with_dataset(
                    DatasetId(40),
                    Arc::new(MemFiles::new(40).with_export_id([0x51; 16])),
                )
                .with_dataset(
                    DatasetId(41),
                    Arc::new(MemFiles::new(41).with_export_id([0x52; 16])),
                ),
        )
        .with_state(
            StateServices::new()
                .with_namespace("webdav-locks", Arc::new(MemState::default()))
                .with_namespace(
                    contracts::state::IDENTITY_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(
                    contracts::state::AUTHZ_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(
                    contracts::state::AUTHZ_RESOURCE_STATE_NS,
                    Arc::new(MemState::default()),
                ),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![
            acme_share, beta_share,
        ]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;

    let mut cfg = WebdavGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };
    cfg.auth.oidc = Some(gamja_gw_webdav::config::OidcSettings {
        issuer: issuer.clone(),
        client_id: "gamja-webdav".into(),
        allowed_algorithms: vec!["EdDSA".into()],
        approved_endpoint_origins: vec![],
    });
    let gw = WebdavGatewayNode::start(cfg).await?;

    let auth = gw.authority().unwrap();
    let root = auth::authz::ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &root,
        auth::authz::UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        auth::authz::UpsertPolicyInput {
            namespace: "root".into(),
            name: "tenant-dav-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read","webdav:List","webdav:Write","webdav:Delete","webdav:Lock"],"Resource":["arn:gamja:webdav:::share/${aws:PrincipalTag/tenant_id}","arn:gamja:webdav:::share/${aws:PrincipalTag/tenant_id}/*"]}]}"#.into(),
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "tenant-dav".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec!["tenant-dav-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;

    let now = model::time::now_secs();
    let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"k1"}"#);
    let pay = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "iss": issuer,
            "sub": "tenant-dav-user",
            "aud": "gamja-webdav",
            "iat": now,
            "exp": now + 600,
            "role": "tenant-dav",
            "https://aws.amazon.com/tags": { "principal_tags": { "tenant_id": "acme" } }
        })
        .to_string(),
    );
    let msg = format!("{hdr}.{pay}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(msg.as_bytes()).to_bytes());
    let jwt = format!("{msg}.{sig}");
    let basic = format!("Basic {}", STANDARD.encode(format!("tenant-dav:{jwt}")));
    let bearer = format!("Bearer {jwt}");

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let base = format!("http://{}", gw.webdav_addr());
    for (idx, auth_hdr) in [&basic, &bearer].into_iter().enumerate() {
        let dir_path = format!("/dav/acme/folder-{idx}");
        let mk = client
            .send(
                transport::http_client::HttpRequest::new(
                    transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
                    format!("{base}{dir_path}"),
                )
                .header("authorization", auth_hdr)
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mk.status, 201);

        let deny = client
            .send(
                transport::http_client::HttpRequest::new(
                    transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
                    format!("{base}/dav/beta/denied-{idx}"),
                )
                .header("authorization", auth_hdr)
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny.status, 403);
    }

    oidc_task.abort();
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn webdav_gateway_syncs_quarantine_from_agent_and_rejects_writes_with_403() -> Result<()> {
    use contracts::{
        QUARANTINED_MSG,
        security_shield::{QuarantineTarget, QuarantinedPrincipal, SHIELD_STATE_NS},
    };

    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 31,
        revision: 1,
        slot: 1,
        read_only: false,
    };
    let files = Arc::new(
        MemFiles::new(31)
            .with_export_id([0x44; 16])
            .with_write_batch_limit(None),
    );
    let identity_state = Arc::new(MemState::default());
    let shield_state = Arc::new(MemState::default());

    // Pre-seed local admin credentials in the shared `identity` StateStore.
    let origin = "http://127.0.0.1:8081";
    let mut seed_cfg = auth::Config::new(origin)?;
    seed_cfg.network.allow_insecure_loopback = true;
    seed_cfg.providers.bootstrap_admin_password = Some("Webdav-Admin-Pass-1234!".to_owned().into());
    let seed_auth = auth::Authority::new(identity_state.clone(), seed_cfg).await?;
    seed_auth.quiesce(Duration::from_secs(2)).await?;

    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(31), files))
        .with_state(
            StateServices::new()
                .with_namespace("webdav-locks", Arc::new(MemState::default()))
                .with_namespace(contracts::state::IDENTITY_STATE_NS, identity_state.clone())
                .with_namespace(
                    contracts::state::AUTHZ_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(
                    contracts::state::AUTHZ_RESOURCE_STATE_NS,
                    Arc::new(MemState::default()),
                )
                .with_namespace(SHIELD_STATE_NS, shield_state.clone()),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        bind: lo,
        metrics_bind: None,
        public_origin: origin.into(),
        allow_insecure_loopback: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..WebdavGatewayConfig::default()
    })
    .await?;

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let base = format!("http://{}", gw.webdav_addr());

    // Log in as local admin to obtain a WebDAV session cookie + CSRF token.
    let login = client
        .send(
            transport::http_client::HttpRequest::post(format!("{base}/auth/local/login"))
                .header("content-type", "application/json")
                .unwrap()
                .header("origin", origin)
                .unwrap()
                .body(
                    serde_json::json!({
                        "username": "admin",
                        "password": "Webdav-Admin-Pass-1234!"
                    })
                    .to_string()
                    .into_bytes(),
                ),
        )
        .await
        .unwrap();
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_json: serde_json::Value = serde_json::from_slice(&login.body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();

    let mkcol = |path: &str| {
        transport::http_client::HttpRequest::new(
            transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
            format!("{base}{path}"),
        )
        .header("cookie", &cookie)
        .unwrap()
        .header("origin", origin)
        .unwrap()
        .header("x-csrf-token", &csrf)
        .unwrap()
    };

    // 1. Before quarantine: WebDAV MKCOL succeeds with 201 Created.
    assert_eq!(
        client.send(mkcol("/dav/docs/before")).await.unwrap().status,
        201
    );

    // 2. Agent publishes `admin` in `__gamja_shield/quarantine_list` -> gw-webdav syncs & rejects!
    let q = vec![QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "admin".into(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-dav-1".into(),
        quarantined_at_ms: model::time::now_ms(),
        quarantined_by: "controller".into(),
    }];
    shield_state.save("quarantine_list", &serde_json::to_vec(&q).unwrap())?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined("admin"));

    let blocked = client.send(mkcol("/dav/docs/blocked")).await.unwrap();
    assert_eq!(blocked.status, 403);
    assert_eq!(blocked.text().unwrap(), QUARANTINED_MSG);

    // 3. Clearing quarantine list restores WebDAV writes cleanly.
    shield_state.save("quarantine_list", b"[]")?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined("admin"));
    assert_eq!(
        client.send(mkcol("/dav/docs/after")).await.unwrap().status,
        201
    );

    // 4. Live periodic background security sync propagates cross-gateway revocation epoch bumps.
    let target_epoch = gw.authority().unwrap().local_revocation_epoch() + 1;
    identity_state.save(auth::AUTH_REVOCATION_EPOCH_KEY, &target_epoch.to_be_bytes())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline
        && gw.authority().unwrap().local_revocation_epoch() < target_epoch
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        gw.authority().unwrap().local_revocation_epoch(),
        target_epoch
    );

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
