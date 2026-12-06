#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/shield_and_outbox.rs"]
mod shield_and_outbox;
#[path = "integration/sts_service_account.rs"]
mod sts_service_account;

use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    events::CloudEvent,
    state::RecordVisit,
    test_support::MemObjects,
};
use gamja_gw_s3::{
    S3GatewayConfig, S3GatewayNode, config::BootstrapSettings, outbox::AUTO_RAG_STATE_NS,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, ServerHandle, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-integration-token-32bytes";
const AK: &str = "AKTEST0001";
const SK: &str = "SKTESTSECRET0001";

#[derive(Default)]
struct MemState {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
    events: Mutex<Vec<CloudEvent>>,
    save_delay: Duration,
}

impl MemState {
    fn with_delay(save_delay: Duration) -> Self {
        Self {
            save_delay,
            ..Default::default()
        }
    }
    fn events(&self) -> Vec<CloudEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.map.lock().unwrap().get(key).cloned().map(Bytes::from))
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|k| self.load(k))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if !self.save_delay.is_zero() {
            std::thread::sleep(self.save_delay);
        }
        if key.starts_with("event/") {
            self.events
                .lock()
                .unwrap()
                .push(CloudEvent::from_json_bytes(bytes)?);
            return Ok(());
        }
        self.map.lock().unwrap().insert(key.into(), bytes.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, pfx: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let m = self.map.lock().unwrap();
        let keys = m
            .keys()
            .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim)
            .cloned()
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut m = self.map.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Missing if m.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Revision(rev)
                    if m.get(&c.key).map(|v| model::ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("rev".into()));
                }
                _ => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => _ = m.insert(c.key.clone(), v.clone()),
                None => _ = m.remove(&c.key),
            }
        }
        Ok(())
    }
}

struct MemCatalog(Mutex<Vec<Container>>);

impl MemCatalog {
    fn buckets(names: &[&str]) -> Arc<Self> {
        let list = names
            .iter()
            .enumerate()
            .map(|(i, n)| Container {
                kind: ContainerKind::Bucket,
                name: (*n).into(),
                id: (*n).into(),
                dataset: 10 + i as u64,
                revision: 1,
                slot: i as u32,
                read_only: false,
            })
            .collect();
        Arc::new(Self(Mutex::new(list)))
    }
}

impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut g = self.0.lock().unwrap();
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset: 100 + g.len() as u64,
            revision: 1,
            slot: 0,
            read_only: r.read_only,
        };
        g.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: ContainerKind, name: &str, _: u64) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .retain(|c| !(c.kind == kind && c.name == name));
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn now_secs() -> u64 {
    model::time::now_secs()
}

fn amz_date_now() -> String {
    let s = now_secs();
    let (days, rem) = ((s / 86_400) as i64, s % 86_400);
    let (h, m, sc) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, mo) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let yr = yoe as i64 + era * 400 + i64::from(mo <= 2);
    format!("{yr:04}{mo:02}{d:02}T{h:02}{m:02}{sc:02}Z")
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    &xml[start..start + xml[start..].find(&format!("</{tag}>")).unwrap()]
}

#[allow(clippy::too_many_arguments)]
async fn send_signed(
    client: &transport::http_client::HttpClient,
    method: &str,
    addr: SocketAddr,
    path: &str,
    query: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    (ak, sk, tok): (&str, &str, Option<&str>),
) -> transport::http_client::HttpResponse {
    let host = addr.to_string();
    let (date, hash) = (amz_date_now(), sha256_hex(body));
    let mut hdrs = vec![
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, &hash),
        (contracts::headers::amz::DATE, &date),
    ];
    if let Some(t) = tok {
        hdrs.push((contracts::headers::amz::SECURITY_TOKEN, t));
    }
    for (k, v) in extra {
        if !k.starts_with("x-gamja-") && *k != "content-type" {
            hdrs.push((k, v));
        }
    }
    let creds = SigV4Credentials {
        access_key: ak,
        secret_key: sk,
        region: "us-east-1",
        service: "s3",
    };
    let authz = sign_v4(creds, method, path, query, &hdrs, &date, &hash);
    let url = if query.is_empty() {
        format!("http://{host}{path}")
    } else {
        format!("http://{host}{path}?{query}")
    };
    let mut req = transport::http_client::HttpRequest::new(method.parse().unwrap(), url)
        .header("host", &host)
        .unwrap()
        .header(contracts::headers::amz::DATE, &date)
        .unwrap()
        .header(contracts::headers::amz::CONTENT_SHA256, &hash)
        .unwrap()
        .header("authorization", &authz)
        .unwrap()
        .body(body.to_vec());
    if let Some(t) = tok {
        req = req
            .header(contracts::headers::amz::SECURITY_TOKEN, t)
            .unwrap();
    }
    for (k, v) in extra {
        req = req.header(k, v).unwrap();
    }
    client.send(req).await.unwrap()
}

fn start_agent(
    buckets: &[&str],
    id: Arc<MemState>,
    outbox: Arc<MemState>,
    shield: Arc<MemState>,
) -> Result<ServerHandle> {
    start_agent_with_authz(
        buckets,
        id,
        Arc::new(MemState::default()),
        Arc::new(MemState::default()),
        outbox,
        shield,
    )
}

fn start_agent_with_authz(
    buckets: &[&str],
    id: Arc<MemState>,
    authz: Arc<MemState>,
    authz_resource: Arc<MemState>,
    outbox: Arc<MemState>,
    shield: Arc<MemState>,
) -> Result<ServerHandle> {
    let objs = ObjectServices::scoped()
        .with_scope(
            "user",
            Arc::new(MemObjects::new().with_branch_envelopes(true)),
        )
        .with_scope("tenant:s3-parts", Arc::new(MemObjects::default()));
    let state = StateServices::new()
        .with_namespace("s3-state", Arc::new(MemState::default()))
        .with_namespace("identity", id)
        .with_namespace(contracts::state::AUTHZ_STATE_NS, authz)
        .with_namespace(contracts::state::AUTHZ_RESOURCE_STATE_NS, authz_resource)
        .with_namespace(AUTO_RAG_STATE_NS, outbox)
        .with_namespace("__gamja_shield", shield);
    let svc = MultiplexServices::default()
        .with_objects(objs)
        .with_state(state)
        .with_catalog(CatalogServices::new(MemCatalog::buckets(buckets)));
    start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svc)
}

struct Harness {
    _dir: tempfile::TempDir,
    agent: ServerHandle,
    gw: S3GatewayNode,
    client: transport::http_client::HttpClient,
    outbox: Arc<MemState>,
    shield: Arc<MemState>,
}

impl Harness {
    async fn start(
        buckets: &[&str],
        delay: Duration,
        adjust: impl FnOnce(&mut S3GatewayConfig),
    ) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (id, outbox, shield) = (
            Arc::new(MemState::default()),
            Arc::new(MemState::with_delay(delay)),
            Arc::new(MemState::default()),
        );
        let agent = start_agent(buckets, id, outbox.clone(), shield.clone())?;
        let mut cfg = base_cfg(&dir.path().join("spool"), agent.address());
        adjust(&mut cfg);
        let gw = S3GatewayNode::start(cfg).await?;
        Ok(Self {
            _dir: dir,
            agent,
            gw,
            client: transport::http_client::HttpClient::new(Default::default()).unwrap(),
            outbox,
            shield,
        })
    }
    async fn call(
        &self,
        m: &str,
        p: &str,
        q: &str,
        b: &[u8],
        h: &[(&str, &str)],
    ) -> transport::http_client::HttpResponse {
        send_signed(
            &self.client,
            m,
            self.gw.s3_addr(),
            p,
            q,
            b,
            h,
            (AK, SK, None),
        )
        .await
    }
    async fn put_ok(&self, p: &str, b: &[u8]) {
        assert_eq!(self.call("PUT", p, "", b, &[]).await.status, 200);
    }
    async fn put_status(&self, p: &str, b: &[u8]) -> u16 {
        self.call("PUT", p, "", b, &[]).await.status.as_u16()
    }
    async fn del_status(&self, p: &str) -> u16 {
        self.call("DELETE", p, "", b"", &[]).await.status.as_u16()
    }
    async fn shutdown(self) -> Result<()> {
        self.gw.shutdown().await?;
        self.agent.shutdown()?;
        Ok(())
    }
}

fn base_cfg(work_dir: &std::path::Path, agent_addr: SocketAddr) -> S3GatewayConfig {
    let mut cfg = S3GatewayConfig::default();
    cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.base.metrics_bind = None;
    cfg.work_directory = work_dir.to_path_buf();
    cfg.access.static_credentials = vec![s3::Credential {
        access_key: AK.into(),
        secret_key: SK.into(),
        buckets: vec!["demo".into()],
        read: true,
        write: true,
    }];
    cfg.base.bootstrap = Some(BootstrapSettings {
        controller_seeds: Vec::new(),
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent_addr.to_string()),
        tls_dir: None,
        agent_token: Some(AGENT_TOKEN.into()),
        agent_token_file: None,
    });
    cfg.access.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.access.auth.allow_insecure_loopback = true;
    cfg
}

fn probe_status(addr: SocketAddr, path: &str) -> u16 {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn s3_gateway_sigv4_probes_and_branch_isolation_rbac() -> Result<()> {
    let cred = |ak: &str, sk: &str, b: &str, write: bool| s3::Credential {
        access_key: ak.into(),
        secret_key: sk.into(),
        buckets: vec![b.into()],
        read: true,
        write,
    };
    let h = Harness::start(&["demo", "other"], Duration::ZERO, |c| {
        c.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        c.access.static_credentials = vec![
            cred(AK, SK, "demo", true),
            cred("AKREAD01", "SKREAD01", "demo", false),
            cred("AKOTHER01", "SKOTHER01", "other", true),
        ];
    })
    .await?;
    let m = h.gw.metrics_addr().expect("metrics");
    assert_eq!(
        (probe_status(m, "/livez"), probe_status(m, "/readyz")),
        (200, 200)
    );

    let addr = h.gw.s3_addr();
    let (w, r, o) = (
        (AK, SK, None),
        ("AKREAD01", "SKREAD01", None),
        ("AKOTHER01", "SKOTHER01", None),
    );
    let go = |m, b, hdrs, c| send_signed(&h.client, m, addr, "/demo/k.txt", "", b, hdrs, c);

    let bad_as_of = [
        (contracts::headers::BRANCH, "feat-a"),
        (contracts::headers::AS_OF, "not-a-timestamp"),
    ];
    let ro_as_of = [
        (contracts::headers::BRANCH, "feat-a"),
        (contracts::headers::AS_OF, "1000"),
    ];
    let feat = [(contracts::headers::BRANCH, "feat-a")];
    for (m, b, hdrs, c, want) in [
        ("PUT", b"main-v1".as_slice(), &[][..], w, 200),
        (
            "GET",
            b"",
            &[(contracts::headers::BRANCH, "bad branch")][..],
            w,
            400,
        ),
        ("GET", b"", &bad_as_of[..], w, 400),
        ("PUT", b"feat-v2", &feat[..], w, 200),
        ("PUT", b"feat-v2", &ro_as_of[..], w, 400),
        ("PUT", b"denied", &feat[..], r, 403),
        ("GET", b"", &feat[..], o, 403),
    ] {
        assert_eq!(go(m, b, hdrs, c).await.status, want);
    }
    let main_h = [
        (contracts::headers::BRANCH, "main"),
        (contracts::headers::AS_OF, "latest"),
    ];
    for (hdrs, want) in [
        (&[][..], b"main-v1".as_slice()),
        (&main_h[..], b"main-v1"),
        (&feat[..], b"feat-v2"),
    ] {
        let res = go("GET", b"", hdrs, r).await;
        assert_eq!((res.status.as_u16(), res.body.as_ref()), (200, want));
    }
    h.shutdown().await
}
