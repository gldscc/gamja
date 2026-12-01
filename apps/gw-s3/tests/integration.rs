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
    ObjectPublication, ObjectService, StateCondition, StateMutation, StatePage, StateStore,
    StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    events::CloudEvent,
    state::RecordVisit,
};
use gamja_gw_s3::{
    S3GatewayConfig, S3GatewayNode,
    config::{BootstrapSettings, StaticCredential},
    outbox::AUTO_RAG_STATE_NS,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, ServerHandle, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-integration-token-32bytes";
const AK: &str = "AKTEST0001";
const SK: &str = "SKTESTSECRET0001";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects {
    data: Mutex<ObjectMap>,
    branch: Mutex<ObjectMap>,
}

impl MemObjects {
    fn resolve<'a>(&'a self, key: &'a str) -> (&'a Mutex<ObjectMap>, String) {
        if let Some(rest) = key.strip_prefix("\x1ebr\x1e")
            && let Some((br, tail)) = rest.split_once('\x1e')
            && let Some((as_of, inner)) = tail.split_once('\x1e')
        {
            if br == "main" && as_of.is_empty() {
                return (&self.data, inner.to_owned());
            }
            return (&self.branch, format!("{br}\x1e{as_of}\x1e{inner}"));
        }
        (&self.data, key.to_owned())
    }
}

impl ObjectService for MemObjects {
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (map, k) = self.resolve(key);
        if let Some((i, _)) = map.lock().unwrap().get(&(ds.0, k)) {
            return Ok(i.clone());
        }
        if key.starts_with("\x1ebr\x1e") {
            let inner = key.rsplit('\x1e').next().unwrap_or(key).to_owned();
            if let Some((i, _)) = self.data.lock().unwrap().get(&(ds.0, inner)) {
                let mut info = i.clone();
                info.key = key.to_owned();
                return Ok(info);
            }
        }
        Err(Error::NotFound)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        self.put_object_bytes(ds, k, &buf, c, m)
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        b: &[u8],
        _: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let (map, rk) = self.resolve(k);
        let mut g = map.lock().unwrap();
        let n = g.len() as u64 + 1;
        let f = model::FileReference {
            export_id: [1; 16],
            inode: n,
            generation: n,
            change: n,
        };
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            f,
            b.len() as u64,
            Some(model::ChunkId::from_bytes(b)),
            m.to_vec(),
            Some(1_700_000_000),
        )?;
        g.insert((ds.0, rk), (info.clone(), b.to_vec()));
        Ok(info)
    }
    fn get_range(&self, obj: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let (_, k) = self.resolve(&obj.key);
        let (s, e) = (off as usize, (off + len) as usize);
        if let Some((_, b)) = self.branch.lock().unwrap().get(&(obj.dataset_id.0, k)) {
            out.write_all(&b[s..e])?;
            return Ok(());
        }
        let d = self.data.lock().unwrap();
        let (_, b) = d
            .get(&(obj.dataset_id.0, obj.key.clone()))
            .ok_or(Error::NotFound)?;
        out.write_all(&b[s..e])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, key: &str, _: ObjectCondition) -> Result<()> {
        let (map, k) = self.resolve(key);
        map.lock().unwrap().remove(&(ds.0, k));
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let m = self.data.lock().unwrap();
        let objects = m
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(lim)
            .map(|(_, (i, _))| i.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }
    fn rename_object(&self, ds: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut m = self.data.lock().unwrap();
        let (mut i, b) = m.remove(&(ds.0, src.into())).ok_or(Error::NotFound)?;
        i.key = dst.into();
        m.insert((ds.0, dst.into()), (i, b));
        Ok(())
    }
}

impl ObjectPublication for MemObjects {
    fn lookup_publication(&self, _: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        Ok(None)
    }
    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        self.put_object(
            r.dataset_id,
            &r.key,
            input,
            r.condition,
            &r.application_metadata,
        )
    }
}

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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
    client: &reqwest::Client,
    method: &str,
    addr: SocketAddr,
    path: &str,
    query: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    (ak, sk, tok): (&str, &str, Option<&str>),
) -> reqwest::Response {
    let host = addr.to_string();
    let (date, hash) = (amz_date_now(), sha256_hex(body));
    let mut hdrs = vec![
        ("host", host.as_str()),
        ("x-amz-content-sha256", &hash),
        ("x-amz-date", &date),
    ];
    if let Some(t) = tok {
        hdrs.push(("x-amz-security-token", t));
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
    let mut req = client
        .request(method.parse().unwrap(), url)
        .header("host", &host)
        .header("x-amz-date", &date)
        .header("x-amz-content-sha256", &hash)
        .header("authorization", authz)
        .body(body.to_vec());
    if let Some(t) = tok {
        req = req.header("x-amz-security-token", t);
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    req.send().await.unwrap()
}

fn start_agent(
    buckets: &[&str],
    id: Arc<MemState>,
    outbox: Arc<MemState>,
    shield: Arc<MemState>,
) -> Result<ServerHandle> {
    let objs = ObjectServices::scoped()
        .with_scope("user", Arc::new(MemObjects::default()))
        .with_scope("tenant:s3-parts", Arc::new(MemObjects::default()));
    let state = StateServices::new()
        .with_namespace("s3-state", Arc::new(MemState::default()))
        .with_namespace("identity", id)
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
    client: reqwest::Client,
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
            client: reqwest::Client::new(),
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
    ) -> reqwest::Response {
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
        assert_eq!(self.call("PUT", p, "", b, &[]).await.status(), 200);
    }
    async fn put_status(&self, p: &str, b: &[u8]) -> u16 {
        self.call("PUT", p, "", b, &[]).await.status().as_u16()
    }
    async fn del_status(&self, p: &str) -> u16 {
        self.call("DELETE", p, "", b"", &[]).await.status().as_u16()
    }
    async fn shutdown(self) -> Result<()> {
        self.gw.shutdown().await?;
        self.agent.shutdown()?;
        Ok(())
    }
}

fn base_cfg(work_dir: &std::path::Path, agent_addr: SocketAddr) -> S3GatewayConfig {
    let mut cfg = S3GatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        work_directory: work_dir.to_path_buf(),
        static_credentials: vec![StaticCredential {
            access_key: AK.into(),
            secret_key: SK.into(),
            buckets: vec!["demo".into()],
            read: true,
            write: true,
        }],
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..S3GatewayConfig::default()
    };
    cfg.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.auth.allow_insecure_loopback = true;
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
    let cred = |ak: &str, sk: &str, b: &str, write: bool| StaticCredential {
        access_key: ak.into(),
        secret_key: sk.into(),
        buckets: vec![b.into()],
        read: true,
        write,
    };
    let h = Harness::start(&["demo", "other"], Duration::ZERO, |c| {
        c.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        c.static_credentials = vec![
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
        ("x-gamja-branch", "feat-a"),
        ("x-gamja-as-of", "not-a-timestamp"),
    ];
    let ro_as_of = [("x-gamja-branch", "feat-a"), ("x-gamja-as-of", "1000")];
    let feat = [("x-gamja-branch", "feat-a")];
    for (m, b, hdrs, c, want) in [
        ("PUT", b"main-v1".as_slice(), &[][..], w, 200),
        ("GET", b"", &[("x-gamja-branch", "bad branch")][..], w, 400),
        ("GET", b"", &bad_as_of[..], w, 400),
        ("PUT", b"feat-v2", &feat[..], w, 200),
        ("PUT", b"feat-v2", &ro_as_of[..], w, 400),
        ("PUT", b"denied", &feat[..], r, 403),
        ("GET", b"", &feat[..], o, 403),
    ] {
        assert_eq!(go(m, b, hdrs, c).await.status(), want);
    }
    let main_h = [("x-gamja-branch", "main"), ("x-gamja-as-of", "latest")];
    for (hdrs, want) in [
        (&[][..], b"main-v1".as_slice()),
        (&main_h[..], b"main-v1"),
        (&feat[..], b"feat-v2"),
    ] {
        let res = go("GET", b"", hdrs, r).await;
        assert_eq!(
            (res.status().as_u16(), res.bytes().await.unwrap().as_ref()),
            (200, want)
        );
    }
    h.shutdown().await
}
