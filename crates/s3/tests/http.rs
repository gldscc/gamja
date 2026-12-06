#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::disallowed_types)]
#[path = "http/admission.rs"]
mod admission;
#[path = "http/authentication.rs"]
mod authentication;
#[path = "http/batch_delete.rs"]
mod batch_delete;
#[path = "http/preflight.rs"]
mod preflight;
#[path = "http/upload_part_copy.rs"]
mod upload_part_copy;

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use contracts::{
    ObjectPublication, ObjectService, StateCondition, StateMutation, StatePage, StateStore,
    StateValue,
};
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Full};
use md5::{Digest, Md5};
use model::*;
use s3::{Config, Gateway, PersistentState};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;

const ACCESS: &str = "test-access";
const SECRET: &str = "test-secret";

#[derive(Default)]
struct PutGate {
    started: AtomicBool,
    released: Mutex<bool>,
    changed: Condvar,
    calls: AtomicU64,
}

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
type PublicationMap = BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>;

#[derive(Default)]
struct MemoryStore {
    objects: Mutex<ObjectMap>,
    history: Mutex<BTreeMap<(u64, u128), Vec<u8>>>,
    publications: Mutex<PublicationMap>,
    next: AtomicU64,
    buffered_puts: AtomicU64,
    put_gate: Mutex<Option<Arc<PutGate>>>,
}

impl ObjectService for MemoryStore {
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
        let g = self.objects.lock().unwrap();
        g.get(&(ds.0, k.into()))
            .map(|(o, _)| o.clone())
            .ok_or(Error::NotFound)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        if let Some(g) = self.put_gate.lock().unwrap().clone() {
            g.calls.fetch_add(1, Ordering::Relaxed);
            g.started.store(true, Ordering::Release);
            let mut rel = g.released.lock().unwrap();
            while !*rel {
                rel = g.changed.wait(rel).unwrap();
            }
        }
        let mut bytes = Vec::new();
        r.read_to_end(&mut bytes)?;
        let mut objs = self.objects.lock().unwrap();
        let prev = objs.get(&(ds.0, k.into())).map(|(o, _)| o);
        if !matches_cond(c, prev) {
            return Err(Error::Conflict("version".into()));
        }
        let generation = prev.map_or(0, |o| o.generation) + 1;
        let op = OperationId(self.next.fetch_add(1, Ordering::Relaxed) as u128 + 1);
        let receipt = PreparedReceipt {
            dataset_id: ds,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let co = CommittedObject {
            dataset_id: ds,
            key: k.into(),
            generation,
            receipt,
        };
        let mut obj = ObjectInfo::from_blob(co, meta.to_vec())?;
        obj.modified_unix_seconds = Some(now_secs());
        self.history
            .lock()
            .unwrap()
            .insert((ds.0, op.0), bytes.clone());
        objs.insert((ds.0, k.into()), (obj.clone(), bytes));
        Ok(obj)
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        mut b: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.buffered_puts.fetch_add(1, Ordering::Relaxed);
        self.put_object(ds, k, &mut b, c, m)
    }
    fn get_range(&self, o: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let ObjectReference::Blob(r) = &o.reference else {
            return Err(Error::InvalidArgument("ref".into()));
        };
        let hist = self.history.lock().unwrap();
        let data = hist
            .get(&(o.dataset_id.0, r.operation_id.0))
            .ok_or(Error::NotFound)?;
        let end = off
            .checked_add(len)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let sl = data
            .get(off as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(sl)?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        let mut objs = self.objects.lock().unwrap();
        if !matches_cond(c, objs.get(&(ds.0, k.into())).map(|(o, _)| o)) {
            return Err(Error::Conflict("version".into()));
        }
        objs.remove(&(ds.0, k.into()));
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        p: &str,
        a: Option<&str>,
        l: usize,
    ) -> Result<ObjectPage> {
        let objs = self.objects.lock().unwrap();
        let mut found: Vec<_> = objs
            .iter()
            .filter(|((id, k), _)| {
                *id == ds.0 && k.starts_with(p) && a.is_none_or(|x| k.as_str() > x)
            })
            .map(|(_, (o, _))| o.clone())
            .take(l + 1)
            .collect();
        let more = found.len() > l;
        found.truncate(l);
        let next_cursor = more.then(|| found.last().map(|o| o.key.clone())).flatten();
        Ok(ObjectPage {
            objects: found,
            next_cursor,
        })
    }
    fn rename_object(&self, ds: DatasetId, s: &str, d: &str) -> Result<()> {
        let mut objs = self.objects.lock().unwrap();
        let (mut o, b) = objs.remove(&(ds.0, s.into())).ok_or(Error::NotFound)?;
        o.key = d.into();
        objs.insert((ds.0, d.into()), (o, b));
        Ok(())
    }
}

impl ObjectPublication for MemoryStore {
    fn lookup_publication(&self, req: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let pubs = self.publications.lock().unwrap();
        let Some((sig, info)) = pubs.get(&(req.dataset_id.0, req.request_id.0)) else {
            return Ok(None);
        };
        if *sig != req.signature {
            return Err(Error::Conflict("publication signature mismatch".into()));
        }
        Ok(Some(info.clone()))
    }

    fn put_object_once(
        &self,
        req: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        if let Some(info) = self.lookup_publication(req)? {
            return Ok(info);
        }
        let info = self.put_object(
            req.dataset_id,
            &req.key,
            input,
            req.condition,
            &req.application_metadata,
        )?;
        self.publications.lock().unwrap().insert(
            (req.dataset_id.0, req.request_id.0),
            (req.signature, info.clone()),
        );
        Ok(info)
    }
}

#[derive(Default)]
struct MemoryStateStore(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemoryStateStore {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Bytes::from))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.0.lock().unwrap();
        let mut keys: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let more = keys.len() > limit;
        keys.truncate(limit);
        let next_cursor = more.then(|| keys.last().cloned()).flatten();
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Any => {}
                StateCondition::Missing if map.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Missing => {}
                StateCondition::Revision(rev)
                    if map.get(&c.key).map(|v| ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("revision".into()));
                }
                StateCondition::Revision(_) => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => _ = map.insert(c.key.clone(), v.clone()),
                None => _ = map.remove(&c.key),
            }
        }
        Ok(())
    }
}

fn memory_persistent_state() -> PersistentState {
    PersistentState {
        records: Arc::new(MemoryStateStore::default()),
        parts: Arc::new(MemoryStore::default()),
    }
}

fn now_secs() -> u64 {
    model::time::now_secs()
}

fn matches_cond(c: ObjectCondition, prev: Option<&ObjectInfo>) -> bool {
    match c {
        ObjectCondition::Any => true,
        ObjectCondition::Missing => prev.is_none(),
        ObjectCondition::Version(v) => prev.is_some_and(|o| o.version == v),
    }
}

struct Running {
    gateway: Gateway,
    address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Running {
    async fn start(store: Arc<dyn ObjectService>, path: &Path) -> Self {
        Self::start_cfg(store, path, |_| {}).await
    }
    async fn start_native(pool: &pool::Pool, path: &Path) -> Self {
        let st = native_state(pool);
        Self::start_cfg(pool.user_objects(), path, |c| {
            c.multipart.persistent_state = st;
        })
        .await
    }
    async fn start_cfg(
        store: Arc<dyn ObjectService>,
        path: &Path,
        adj: impl FnOnce(&mut Config),
    ) -> Self {
        let mut cfg = Config::new(path.to_owned(), memory_persistent_state());
        cfg.security
            .buckets
            .insert("test-bucket".into(), DatasetId(1));
        (cfg.limits.max_object_bytes, cfg.limits.max_spool_bytes) = (8 << 20, 64 << 20);
        cfg.limits.request_timeout = Duration::from_secs(10);
        (cfg.limits.max_active_requests, cfg.limits.max_connections) = (4, 64);
        adj(&mut cfg);
        if cfg.security.credential_provider.is_none() {
            struct ConfiguredBucketsProvider(Vec<String>);
            #[async_trait::async_trait]
            impl s3::CredentialProvider for ConfiguredBucketsProvider {
                async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
                    Ok((access_key == ACCESS).then(|| s3::SigningCredential {
                        secret_key: SECRET.into(),
                        session_token: None,
                        expires_at: None,
                        principal: format!("user:{access_key}"),
                    }))
                }
                async fn authorize(
                    &self,
                    access_key: &str,
                    _: Option<&str>,
                    action: &str,
                    resource: &str,
                ) -> Result<bool> {
                    if access_key != ACCESS {
                        return Ok(false);
                    }
                    if action == "s3:ListAllMyBuckets" && resource == "*" {
                        return Ok(true);
                    }
                    Ok(self.0.iter().any(|b| {
                        resource == format!("arn:aws:s3:::{b}")
                            || resource.starts_with(&format!("arn:aws:s3:::{b}/"))
                    }))
                }
            }
            let buckets = cfg.security.buckets.keys().cloned().collect();
            cfg.security.credential_provider = Some(Arc::new(ConfiguredBucketsProvider(buckets)));
        }
        Self::serve_config(store, cfg).await
    }
    async fn serve_config(store: Arc<dyn ObjectService>, cfg: Config) -> Self {
        let gw = Gateway::new(store, cfg).unwrap();
        let handle = gw.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move { gw.serve(listener, async { _ = rx.await }).await });
        Self {
            gateway: handle,
            address,
            stop,
            task,
        }
    }
    async fn stop(self) {
        let _ = self.stop.send(());
        let r = tokio::time::timeout(Duration::from_secs(12), self.task).await;
        r.unwrap().unwrap().unwrap();
    }
    async fn req(&self, m: &str, p: &str) -> Response {
        request(self.address, m, p, vec![], &[], Some(SECRET)).await
    }
    async fn call(&self, m: &str, p: &str, b: &[u8], h: &[(&str, &str)]) -> Response {
        request(self.address, m, p, b.to_vec(), h, Some(SECRET)).await
    }
    async fn st(&self, m: &str, p: &str, b: &[u8], h: &[(&str, &str)]) -> u16 {
        self.call(m, p, b, h).await.status
    }
    async fn get(&self, p: &str) -> Response {
        self.req("GET", p).await
    }
    async fn put(&self, p: &str, b: &[u8]) -> u16 {
        self.st("PUT", p, b, &[]).await
    }
    async fn del(&self, p: &str) -> u16 {
        self.st("DELETE", p, &[], &[]).await
    }
    async fn init_mpu(&self, k: &str, h: &[(&str, &str)]) -> String {
        let r = self
            .call("POST", &format!("/test-bucket/{k}?uploads"), &[], h)
            .await;
        assert_eq!(r.status, 200);
        r.tag("UploadId")
    }
    async fn part(&self, k: &str, id: &str, n: u32, b: &[u8], h: &[(&str, &str)]) -> Response {
        let p = format!("/test-bucket/{k}?uploadId={id}&partNumber={n}");
        self.call("PUT", &p, b, h).await
    }
    async fn done_mpu(&self, k: &str, id: &str, xml: &[u8], h: &[(&str, &str)]) -> Response {
        self.call("POST", &format!("/test-bucket/{k}?uploadId={id}"), xml, h)
            .await
    }
    async fn write_head(
        &self,
        m: &str,
        p: &str,
        b: &[u8],
        h: &[(&str, &str)],
        extra_raw: &str,
    ) -> tokio::net::TcpStream {
        let mut sock = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let mut raw = format!("{m} {p} HTTP/1.1\r\n{extra_raw}");
        for (k, v) in signed_headers(self.address, m, p, b, h, (ACCESS, Some(SECRET))) {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        sock.write_all(raw.as_bytes()).await.unwrap();
        sock
    }
}

async fn wait_for(dur: Duration, mut pred: impl FnMut() -> bool) {
    let dl = tokio::time::Instant::now() + dur;
    while !pred() {
        assert!(tokio::time::Instant::now() < dl);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct FailRecordBatch {
    inner: Arc<dyn StateStore>,
    prefix: &'static str,
    phase: Option<&'static str>,
    armed: AtomicBool,
}

impl StateStore for FailRecordBatch {
    fn load(&self, k: &str) -> Result<Option<StateValue>> {
        self.inner.load(k)
    }
    fn save(&self, k: &str, b: &[u8]) -> Result<()> {
        self.inner.save(k, b)
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.inner.remove(k)
    }
    fn list(&self, p: &str, a: Option<&str>, l: usize) -> Result<StatePage> {
        self.inner.list(p, a, l)
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let hit = changes.iter().any(|c| {
            c.key.starts_with(self.prefix)
                && c.value.as_ref().is_some_and(|b| {
                    self.phase.is_none_or(|ph| {
                        serde_json::from_slice::<serde_json::Value>(b)
                            .is_ok_and(|v| v["phase"] == ph)
                    })
                })
        });
        if hit && self.armed.swap(false, Ordering::AcqRel) {
            return Err(Error::Io(std::io::Error::other("injected state failure")));
        }
        self.inner.apply(changes)
    }
}

fn native_state(pool: &pool::Pool) -> PersistentState {
    PersistentState {
        records: pool.protocol_records("s3-state").unwrap(),
        parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
    }
}

fn crc64nvme(data: &[u8]) -> String {
    use s3s::crypto::Checksum as _;
    let mut h = s3s::checksum::ChecksumHasher {
        crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
        ..Default::default()
    };
    h.update(data);
    h.finalize().checksum_crc64nvme.unwrap()
}

fn complete_xml(parts: &[(u32, &str, Option<&str>)]) -> Vec<u8> {
    let inner: String = parts
        .iter()
        .map(|(n, e, crc)| {
            let ck = crc.map_or(String::new(), |c| {
                format!("<ChecksumCRC64NVME>{c}</ChecksumCRC64NVME>")
            });
            format!("<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag>{ck}</Part>")
        })
        .collect();
    format!("<CompleteMultipartUpload>{inner}</CompleteMultipartUpload>").into_bytes()
}

struct Response {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

impl Response {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn hdr(&self, name: &str) -> &str {
        self.headers[name].to_str().unwrap()
    }
    fn etag(&self) -> String {
        self.hdr("etag").to_owned()
    }
    fn tag(&self, name: &str) -> String {
        let t = self.text();
        let rest = t.split_once(&format!("<{name}>")).unwrap().1;
        rest.split_once(&format!("</{name}>")).unwrap().0.to_owned()
    }
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn amz_timestamp() -> String {
    model::time::format_amz_date(model::time::now_secs())
}

fn sigv4_signature(sec: &str, date: &str, sts: &str) -> String {
    let k1 = hmac(format!("AWS4{sec}").as_bytes(), date);
    let k = hmac(&hmac(&hmac(&k1, "us-east-1"), "s3"), "aws4_request");
    model::hex::encode(&hmac(&k, sts))
}

async fn request(
    addr: SocketAddr,
    m: &str,
    p: &str,
    b: Vec<u8>,
    h: &[(&str, &str)],
    sec: Option<&str>,
) -> Response {
    request_using(addr, m, p, b, h, (ACCESS, sec)).await
}

async fn request_using(
    addr: SocketAddr,
    m: &str,
    p: &str,
    b: Vec<u8>,
    h: &[(&str, &str)],
    cred: (&str, Option<&str>),
) -> Response {
    let hdrs = signed_headers(addr, m, p, &b, h, cred);
    send(addr, m, p, b, hdrs.into_iter().collect()).await
}

fn signed_headers(
    addr: SocketAddr,
    m: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    (ak, sec): (&str, Option<&str>),
) -> BTreeMap<String, String> {
    let amzdate = amz_timestamp();
    let date = &amzdate[..8];
    let mut hdrs = BTreeMap::from([
        ("host".into(), addr.to_string()),
        (
            contracts::headers::amz::CONTENT_SHA256.into(),
            model::hex::encode(&Sha256::digest(body)),
        ),
        (contracts::headers::amz::DATE.into(), amzdate.clone()),
    ]);
    for (k, v) in extra {
        hdrs.insert(k.to_ascii_lowercase(), (*v).to_owned());
    }
    if let Some(sec) = sec {
        let (uri, q) = path.split_once('?').unwrap_or((path, ""));
        let mut qp: Vec<_> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        qp.sort_unstable();
        let qstr = qp
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let signed = hdrs.keys().cloned().collect::<Vec<_>>().join(";");
        let canon_h: String = hdrs
            .iter()
            .map(|(k, v)| format!("{k}:{}\n", v.trim()))
            .collect();
        let ph = &hdrs[contracts::headers::amz::CONTENT_SHA256];
        let canon = format!("{m}\n{uri}\n{qstr}\n{canon_h}\n{signed}\n{ph}");
        let scope = format!("{date}/us-east-1/s3/aws4_request");
        let ch = model::hex::encode(&Sha256::digest(canon.as_bytes()));
        let sts = format!("AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{ch}");
        let sig = sigv4_signature(sec, date, &sts);
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
        );
        hdrs.insert("authorization".into(), auth);
    }
    hdrs
}

async fn send(
    addr: SocketAddr,
    m: &str,
    path: &str,
    body: Vec<u8>,
    hdrs: Vec<(String, String)>,
) -> Response {
    let io = hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(addr).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move { _ = conn.await });
    let mut req = http::Request::builder()
        .method(m)
        .uri(path)
        .header("connection", "close");
    for (k, v) in hdrs {
        req = req.header(k, v);
    }
    let body = Full::new(Bytes::from(body));
    let res = sender.send_request(req.body(body).unwrap()).await.unwrap();
    let (status, headers) = (res.status().as_u16(), res.headers().clone());
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    Response {
        status,
        headers,
        body,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_multipart_reopen_ledger_replay_quota_recovery_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let (img, tr) = (dir.path().join("pool.img"), dir.path().join("transient"));
    let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
    let recs: Arc<dyn StateStore> = Arc::new(FailRecordBatch {
        inner: pool.protocol_records("s3-state").unwrap(),
        prefix: "p/",
        phase: None,
        armed: AtomicBool::new(true),
    });
    let parts = pool.tenant_protocol_objects("s3-parts").unwrap();
    let st = PersistentState {
        records: recs.clone(),
        parts,
    };
    let srv = Running::start_cfg(pool.user_objects(), &tr, |c| {
        c.multipart.persistent_state = st
    })
    .await;
    assert!(!tr.join("uploads").exists() && !tr.join("objects").exists());

    // 1. Failed part publication leaves recovery intent; retry + abort restore exact quota.
    let rid = srv.init_mpu("retry", &[]).await;
    let body = b"retry payload";
    assert_eq!(srv.part("retry", &rid, 1, body, &[]).await.status, 500);
    assert_eq!(recs.list("q/", None, 128).unwrap().keys.len(), 1);
    assert_eq!(srv.part("retry", &rid, 1, body, &[]).await.status, 200);
    let ctl = |r: &dyn StateStore| {
        let raw = r.load("control").unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        (v["bytes"].as_u64(), v["slots"].as_u64())
    };
    assert_eq!(
        ctl(recs.as_ref()),
        (Some(64 * 1024 + 4096 + body.len() as u64), Some(1))
    );
    assert_eq!(
        srv.del(&format!("/test-bucket/retry?uploadId={rid}")).await,
        204
    );
    assert_eq!(ctl(recs.as_ref()), (Some(0), Some(0)));

    // 2. Ordered paged upload listing via raw index.
    let mut ids = Vec::new();
    for k in ["a/x", "a-", "b"] {
        ids.push((k, srv.init_mpu(k, &[]).await));
    }
    let p1 = srv.get("/test-bucket?uploads&max-uploads=1").await;
    assert!(p1.status == 200 && p1.text().contains("<Key>a-</Key>"));
    let m1 = p1.tag("NextUploadIdMarker");
    let u2 = format!("/test-bucket?uploads&max-uploads=1&key-marker=a-&upload-id-marker={m1}");
    let p2 = srv.get(&u2).await;
    assert!(p2.status == 200 && p2.text().contains("<Key>a/x</Key>"));
    for (k, id) in ids {
        assert_eq!(
            srv.del(&format!("/test-bucket/{k}?uploadId={id}")).await,
            204
        );
    }

    // 3. 5 MiB part + CRC64NVME FULL_OBJECT survives raw reopen, idempotent replay, and TTL cleanup.
    let payload = vec![7u8; 5 << 20];
    let ck = crc64nvme(&payload);
    let ck_h = [
        (contracts::headers::amz::CHECKSUM_CRC64NVME, ck.as_str()),
        (contracts::headers::amz::CHECKSUM_TYPE, "FULL_OBJECT"),
    ];
    let init_h = [
        (contracts::headers::amz::CHECKSUM_ALGORITHM, "CRC64NVME"),
        (contracts::headers::amz::CHECKSUM_TYPE, "FULL_OBJECT"),
    ];
    let id = srv.init_mpu("raw-multi", &init_h).await;
    let p = srv
        .part(
            "raw-multi",
            &id,
            1,
            &payload,
            &[(contracts::headers::amz::CHECKSUM_CRC64NVME, &ck)],
        )
        .await;
    assert_eq!(p.status, 200);
    let etag = p.etag();
    assert!(
        !srv.get("/test-bucket?list-type=2")
            .await
            .text()
            .contains("<Key>")
    );
    srv.stop().await;
    drop((recs, pool));
    std::fs::remove_dir_all(&tr).unwrap();

    let pool = pool::Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let srv = Running::start_native(&pool, &tr).await;
    let lp = srv
        .get(&format!("/test-bucket/raw-multi?uploadId={id}"))
        .await;
    assert!(lp.text().contains("<PartNumber>1</PartNumber>"));
    let xml = complete_xml(&[(1, &etag, Some(&ck))]);
    let done = srv.done_mpu("raw-multi", &id, &xml, &ck_h).await;
    assert!(done.status == 200 && done.text().contains(&ck));
    let obj = srv.get("/test-bucket/raw-multi").await;
    assert!(
        obj.status == 200 && obj.body.len() == payload.len() && obj.body.iter().all(|b| *b == 7)
    );
    srv.stop().await;
    drop(pool);
    std::fs::remove_dir_all(&tr).unwrap();

    let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let recs = pool.protocol_records("s3-state").unwrap();
    let srv = Running::start_native(&pool, &tr).await;
    let rep = srv.done_mpu("raw-multi", &id, &xml, &ck_h).await;
    assert!(rep.status == 200 && rep.tag("ETag") == done.tag("ETag"));

    let key = format!("u/{id}");
    let old = recs.load(&key).unwrap().unwrap();
    let mut up: serde_json::Value = serde_json::from_slice(&old).unwrap();
    let touched = up["session"]["touched"].as_u64().unwrap();
    up["session"]["touched"] = 0.into();
    let m = [
        StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&old)),
            value: Some(serde_json::to_vec(&up).unwrap()),
        },
        StateMutation {
            key: format!("t/{touched:020}/{id}"),
            condition: StateCondition::Any,
            value: None,
        },
        StateMutation {
            key: format!("t/{:020}/{id}", 0),
            condition: StateCondition::Missing,
            value: Some(id.as_bytes().to_vec()),
        },
    ];
    recs.apply(&m).unwrap();
    srv.gateway.uploads().cleanup().await.unwrap();
    assert!(
        recs.load(&format!("u/{id}")).unwrap().is_none()
            && ctl(recs.as_ref()) == (Some(0), Some(0))
    );
    assert_eq!(
        srv.get("/test-bucket/raw-multi").await.body.len(),
        payload.len()
    );
    srv.stop().await;
    drop(pool);

    // 4. Publication ledger replays original completion after crash + external overwrite / delete-recreate.
    for (shared, del_first) in [(false, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let (img, tmp) = (dir.path().join("pool.img"), dir.path().join("tmp"));
        let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
        let open_be = |p: &pool::Pool, init: bool| -> Arc<dyn ObjectService> {
            if shared {
                let fs = p.filesystem(DatasetId(1), init).unwrap();
                Arc::new(objects::FileObjects::new(fs).unwrap())
            } else {
                p.user_objects()
            }
        };
        let be = open_be(&pool, true);
        let st = PersistentState {
            records: Arc::new(FailRecordBatch {
                inner: pool.protocol_records("s3-state").unwrap(),
                prefix: "u/",
                phase: Some("Done"),
                armed: AtomicBool::new(true),
            }),
            parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
        };
        let srv = Running::start_cfg(be.clone(), &tmp, |c| c.multipart.persistent_state = st).await;
        let id = srv.init_mpu("replay", &[]).await;
        let etag = srv
            .part("replay", &id, 1, b"completed body", &[])
            .await
            .etag();
        let xml = complete_xml(&[(1, &etag, None)]);
        assert_eq!(srv.done_mpu("replay", &id, &xml, &[]).await.status, 500);
        let orig = srv.req("HEAD", "/test-bucket/replay").await;
        assert_eq!(orig.status, 200);
        let orig_etag = orig.etag();
        if del_first {
            assert_eq!(srv.del("/test-bucket/replay").await, 204);
        }
        assert_eq!(
            srv.put("/test-bucket/replay", b"external replacement")
                .await,
            200
        );
        let ver = be.head_object(DatasetId(1), "replay").unwrap().version;
        srv.stop().await;
        drop((be, pool));
        std::fs::remove_dir_all(&tmp).unwrap();

        let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
        let be = open_be(&pool, false);
        let st = native_state(&pool);
        let srv = Running::start_cfg(be.clone(), &tmp, |c| c.multipart.persistent_state = st).await;
        let rep = srv.done_mpu("replay", &id, &xml, &[]).await;
        assert!(rep.status == 200 && rep.tag("ETag") == orig_etag);
        assert_eq!(
            srv.get("/test-bucket/replay").await.body,
            b"external replacement"
        );
        assert_eq!(be.head_object(DatasetId(1), "replay").unwrap().version, ver);
        srv.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_filesystem_shared_namespace_is_visible_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let pool = pool::Pool::create_image(img, 32 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(1), true).unwrap();
    let objs = Arc::new(objects::FileObjects::new(fs.clone()).unwrap());
    let srv = Running::start(objs.clone(), &dir.path().join("gateway")).await;

    let h = [("content-type", "text/plain"), ("x-amz-meta-source", "s3")];
    let put = srv.call("PUT", "/test-bucket/dir/file", b"hello", &h).await;
    assert_eq!(put.status, 200);
    let old_etag = put.etag();
    let parent = fs.lookup(1, "dir").unwrap();
    let inode = fs.lookup(parent, "file").unwrap();
    let mut buf = [0u8; 5];
    fs.read(inode, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    let h1 = objs
        .head_object(DatasetId(1), "dir/file")
        .unwrap()
        .content_hash;
    assert_eq!(h1, Some(ChunkId::from_bytes(b"hello")));

    fs.write(inode, 0, b"world").unwrap();
    let ckm = [(contracts::headers::amz::CHECKSUM_MODE, "ENABLED")];
    let get = srv.call("GET", "/test-bucket/dir/file", &[], &ckm).await;
    assert!(get.status == 200 && get.body == b"world");
    assert!(get.etag().starts_with("\"v1-") && get.etag() != old_etag);
    assert!(!get.headers.contains_key("x-amz-meta-source"));
    assert!(
        !get.headers
            .contains_key(contracts::headers::amz::CHECKSUM_SHA256)
    );
    assert_eq!(
        objs.head_object(DatasetId(1), "dir/file")
            .unwrap()
            .content_hash,
        None
    );
    let im = [("if-match", old_etag.as_str())];
    assert_eq!(
        srv.st("PUT", "/test-bucket/dir/file", b"stale", &im).await,
        412
    );

    let kind = contracts::files::FileKind::File;
    let native = fs
        .create_node(1, "native", kind, &Default::default(), None)
        .unwrap();
    fs.write(native, 0, b"from native filesystem").unwrap();
    let ng = srv.get("/test-bucket/native").await;
    assert!(ng.status == 200 && ng.body == b"from native filesystem");
    assert_eq!(srv.del("/test-bucket/dir/file").await, 204);
    assert!(fs.lookup(parent, "file").is_err());
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_http_objects_iam_policy_crc64_and_multipart_abort() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let authz_store = Arc::new(
        auth::authz::AuthzStore::new(
            Arc::new(MemoryStateStore::default()),
            Arc::new(MemoryStateStore::default()),
            Default::default(),
        )
        .unwrap(),
    );
    let json = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::test-bucket","arn:aws:s3:::test-bucket/*"]},{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::test-bucket/private/*"}]}"#;
    authz_store
        .put_resource_policy(
            &auth::authz::ActorAuthority::root(),
            auth::authz::UpsertResourcePolicyInput {
                bucket: "test-bucket".into(),
                authoring_namespace: "root".into(),
                policy_json: json.into(),
            },
        )
        .unwrap();
    let authorizer = Arc::new(auth::authz::Authorizer::new(
        authz_store,
        Arc::new(contracts::QuarantineSet::default()),
        Arc::new(auth::authz::DenialEmitter::new(
            Duration::from_secs(60),
            None,
        )),
        120_000,
        4096,
    ));
    let principal =
        contracts::authz::Principal::authenticated(contracts::authz::AuthenticatedPrincipalSpec {
            kind: contracts::authz::PrincipalKind::RoleSession,
            arn: "arn:aws:sts::000000000000:assumed-role/test-role/http".into(),
            namespace: "root".into(),
            userid: "u1".into(),
            role_name: Some("test-role".into()),
            role_session_name: Some("http".into()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: contracts::authz::AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: Some(ACCESS.into()),
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
    struct HttpAuthzProvider {
        authorizer: Arc<auth::authz::Authorizer>,
        principal: contracts::authz::Principal,
    }
    #[async_trait::async_trait]
    impl s3::CredentialProvider for HttpAuthzProvider {
        async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
            Ok((access_key == ACCESS).then(|| s3::SigningCredential {
                secret_key: SECRET.into(),
                session_token: None,
                expires_at: None,
                principal: "user:test-access".into(),
            }))
        }
        async fn authorize(
            &self,
            access_key: &str,
            session_token: Option<&str>,
            action: &str,
            resource: &str,
        ) -> Result<bool> {
            let ctx = s3::S3AuthContext::new(action, resource);
            self.authorize_context(access_key, session_token, &ctx)
                .await
        }
        async fn authorize_context(
            &self,
            access_key: &str,
            _session_token: Option<&str>,
            ctx: &s3::S3AuthContext<'_>,
        ) -> Result<bool> {
            if access_key != ACCESS {
                return Ok(false);
            }
            ctx.with_authz_request(None, |req| self.authorizer.authorize(&self.principal, &req))
                .map(|d| d.is_allow())
        }
    }
    let provider = Arc::new(HttpAuthzProvider {
        authorizer: Arc::clone(&authorizer),
        principal,
    });
    let srv = Running::start_cfg(store, dir.path(), |c| {
        c.security.authorizer = Some(authorizer);
        c.security.credential_provider = Some(provider);
    })
    .await;

    for (p, sec) in [
        ("/test-bucket/key", None),
        ("/test-bucket/key", Some("wrong")),
        ("/other-bucket/key", Some(SECRET)),
    ] {
        assert_eq!(
            request(srv.address, "GET", p, vec![], &[], sec)
                .await
                .status,
            403
        );
    }
    let cp_priv = [("x-amz-copy-source", "/test-bucket/private/secret")];
    for (m, p, b, h, want) in [
        (
            "PUT",
            "/test-bucket/private/secret",
            b"secret".as_slice(),
            &[][..],
            200,
        ),
        ("GET", "/test-bucket/private/secret", b"", &[], 403),
        ("HEAD", "/test-bucket/private/secret", b"", &[], 403),
        ("PUT", "/test-bucket/public-copy", b"", &cp_priv[..], 403),
    ] {
        assert_eq!(srv.st(m, p, b, h).await, want, "{m} {p}");
    }

    let h = [
        ("content-type", "text/plain"),
        ("x-amz-meta-origin", "integration"),
    ];
    let put = srv
        .call("PUT", "/test-bucket/key", b"hello world", &h)
        .await;
    assert_eq!(put.status, 200);
    let etag = put.etag();
    assert_eq!(
        etag,
        format!("\"{}\"", model::hex::encode(&Md5::digest(b"hello world")))
    );
    let hd = srv.req("HEAD", "/test-bucket/key").await;
    assert!(hd.status == 200 && hd.hdr("content-length") == "11");
    assert_eq!(hd.hdr("x-amz-meta-origin"), "integration");
    let rg = srv
        .call("GET", "/test-bucket/key", &[], &[("range", "bytes=6-10")])
        .await;
    assert!(rg.status == 206 && rg.body == b"world" && rg.hdr("content-range") == "bytes 6-10/11");

    let inm = [("if-none-match", etag.as_str())];
    let cp = [("x-amz-copy-source", "/test-bucket/key")];
    let bad_md5 = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
    for (m, p, b, h, want) in [
        ("GET", "/test-bucket/key", b"".as_slice(), &inm[..], 304),
        (
            "PUT",
            "/test-bucket/key",
            b"new",
            &[("if-none-match", "*")][..],
            412,
        ),
        ("PUT", "/test-bucket/bad", b"bad", &bad_md5[..], 400),
        ("HEAD", "/test-bucket/bad", b"", &[], 404),
        ("PUT", "/test-bucket/copy", b"", &cp[..], 200),
    ] {
        assert_eq!(srv.st(m, p, b, h).await, want, "{m} {p}");
    }
    assert_eq!(srv.get("/test-bucket/copy").await.body, b"hello world");
    for _ in 0..2 {
        assert_eq!(srv.del("/test-bucket/key").await, 204);
    }
    for k in ["a/one", "a/two", "b", "c"] {
        assert_eq!(srv.put(&format!("/test-bucket/{k}"), &[1]).await, 200);
    }
    let list = srv
        .get("/test-bucket?list-type=2&delimiter=%2F&max-keys=1")
        .await;
    assert!(list.status == 200 && list.text().contains("<Prefix>a/</Prefix>"));
    let tok = list.tag("NextContinuationToken");
    let nu = format!("/test-bucket?list-type=2&delimiter=%2F&max-keys=1&continuation-token={tok}");
    let next = srv.get(&nu).await;
    assert!(next.status == 200 && next.text().contains("<Key>b</Key>"));

    let data = b"checksum payload";
    let ck = crc64nvme(data);
    let ckh = [(contracts::headers::amz::CHECKSUM_CRC64NVME, ck.as_str())];
    let cput = srv.call("PUT", "/test-bucket/ck", data, &ckh).await;
    assert!(cput.status == 200 && cput.hdr(contracts::headers::amz::CHECKSUM_CRC64NVME) == ck);
    let ckm = [(contracts::headers::amz::CHECKSUM_MODE, "ENABLED")];
    let chead = srv.call("HEAD", "/test-bucket/ck", &[], &ckm).await;
    assert!(chead.status == 200 && chead.hdr(contracts::headers::amz::CHECKSUM_CRC64NVME) == ck);
    let bad = [(contracts::headers::amz::CHECKSUM_CRC64NVME, "AAAAAAAAAAA=")];
    assert_eq!(srv.st("PUT", "/test-bucket/bad-ck", data, &bad).await, 400);

    let aid = srv.init_mpu("abort", &[]).await;
    assert_eq!(
        srv.del(&format!("/test-bucket/abort?uploadId={aid}")).await,
        204
    );
    assert_eq!(
        srv.get(&format!("/test-bucket/abort?uploadId={aid}"))
            .await
            .status,
        404
    );
    srv.stop().await;
}
