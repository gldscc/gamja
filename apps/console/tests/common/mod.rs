#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    agent::*,
    containers::{Container, Create, Directory, Kind as CK},
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    events::{HookConfig, HookDlqEntry, HookUpsertRequest},
    files::*,
    replication::*,
    state::RecordVisit,
    table::*,
};
use gamja_console::{
    ConsoleConfig, ConsoleNode,
    config::{AuthSettings, BootstrapSettings},
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Response, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::Future,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    CatalogServices, ControllerHandler, ControllerHttpResponse as Chr, CreateTableRequest,
    DeleteTableRequest, DescribeTableRequest, FilesServices, ListTablesReply, MetricsSnapshot,
    MetricsSource, MultiplexServices, ObjectServices, ServerConfig, ServerHandle, StateServices,
    TableDirectoryRequest, TableServices, TableTelemetryMetrics,
    pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, unix_now_secs},
    start_controller_tls, start_multiplex, start_multiplex_tls,
};

pub const AGENT_TOKEN: &str = "gamja-console-integration-token-32b";

macro_rules! stub_err {
    {$err:expr; $(fn $f:ident($($a:ty),*) -> $r:ty;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Err($err) })* };
}
macro_rules! ret_stub {
    {$(fn $f:ident($($a:ty),*) -> $r:ty = $v:expr;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Ok($v) })* };
}

pub fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn de<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
fn js<T: DeserializeOwned>(b: &[u8]) -> T {
    serde_json::from_slice(b).unwrap()
}
pub fn to_j<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap()
}
pub fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn paginate<T>(mut v: Vec<T>, lim: usize, key: impl Fn(&T) -> String) -> (Vec<T>, Option<String>) {
    let cur = (v.len() > lim)
        .then(|| {
            v.pop();
            v.last().map(key)
        })
        .flatten();
    (v, cur)
}

pub fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .for_each(|(k, ev)| assert_subset(a.get(k).unwrap_or(&Value::Null), ev)),
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            a.iter().zip(e).for_each(|(av, ev)| assert_subset(av, ev));
        }
        _ => assert_eq!(actual, expected),
    }
}

pub fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.into()),
    ))
}

async fn spawn_http<F, Fut>(ka: bool, handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(hyper::Request<hyper::body::Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let (l, handler) = (
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(handler),
    );
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            let hf = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let hf = hf.clone();
                    async move { Ok::<_, Infallible>(hf(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(ka)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, h)
}
fn json_http(st: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(st)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

type ObjMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
#[derive(Default)]
pub struct MemObjects(Mutex<ObjMap>);
impl ObjectService for MemObjects {
    fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.0
            .lock()
            .unwrap()
            .get(&(ds.0, k.into()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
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
        let mut map = self.0.lock().unwrap();
        let g = map.len() as u64 + 1;
        let fr = model::FileReference {
            export_id: [1; 16],
            inode: g,
            generation: g,
            change: g,
        };
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            fr,
            b.len() as u64,
            Some(ChunkId::from_bytes(b)),
            m.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((ds.0, k.into()), (info.clone(), b.to_vec()));
        Ok(info)
    }
    fn get_range(&self, o: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let map = self.0.lock().unwrap();
        let (_, b) = map
            .get(&(o.dataset_id.0, o.key.clone()))
            .ok_or(Error::NotFound)?;
        out.write_all(&b[off as usize..(off + len) as usize])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, k: &str, _: ObjectCondition) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .remove(&(ds.0, k.into()))
            .ok_or(Error::NotFound)
            .map(|_| ())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let v = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a)
            })
            .map(|(_, (i, _))| i.clone())
            .take(lim + 1)
            .collect();
        let (objects, next_cursor) = paginate(v, lim, |i: &ObjectInfo| i.key.clone());
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
    stub_err! { Error::NotFound; fn rename_object(DatasetId, &str, &str) -> Result<()>; }
}

#[derive(Default)]
pub struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for MemState {
    fn load(&self, k: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(k).cloned().map(Into::into))
    }
    fn save(&self, k: &str, b: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(k.into(), b.to_vec());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
    fn list(&self, pfx: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let v = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim + 1)
            .cloned()
            .collect();
        let (keys, next_cursor) = paginate(v, lim, Clone::clone);
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        for c in changes {
            let cur = g.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => cur.is_none(),
                StateCondition::Revision(r) => cur.is_some_and(|v| ChunkId::from_bytes(v) == r),
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            if let Some(v) = &c.value {
                g.insert(c.key.clone(), v.clone());
            } else {
                g.remove(&c.key);
            }
        }
        Ok(())
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        let map = self.0.lock().unwrap().clone();
        visit(&mut |k| Ok(map.get(k).cloned().map(Into::into)))
    }
}

pub struct MemCatalog(pub Mutex<Vec<Container>>);
impl MemCatalog {
    pub fn ctr(kind: CK, name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind,
            id: name.into(),
            name: name.into(),
            dataset,
            slot,
            revision: 1,
            read_only: false,
        }
    }
}
impl Default for MemCatalog {
    fn default() -> Self {
        Self(Mutex::new(vec![Self::ctr(CK::Bucket, "photos", 10, 1)]))
    }
}
impl Directory for MemCatalog {
    fn containers(&self, kind: CK) -> Result<Vec<Container>> {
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
            id: r.name.clone(),
            name: r.name,
            dataset: 100 + g.len() as u64,
            slot: g.len() as u32 + 1,
            revision: 1,
            read_only: r.read_only,
        };
        g.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: CK, id: &str, _: u64) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        let n = g.len();
        g.retain(|c| !(c.kind == kind && (c.id == id || c.name == id)));
        (g.len() != n).then_some(()).ok_or(Error::NotFound)
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

pub struct MockAgent {
    pub rpc_addr: Mutex<String>,
    pub metrics_addr: Option<String>,
    pub node_state: Mutex<NodeState>,
    pub gc_runs: AtomicU64,
    pub reconcile_calls: AtomicU64,
    pub step_down_calls: AtomicU64,
    pub promote_calls: AtomicU64,
}
impl MockAgent {
    pub fn new(metrics_addr: Option<String>) -> Self {
        Self {
            rpc_addr: Mutex::new("127.0.0.1:7000".into()),
            metrics_addr,
            node_state: Mutex::new(NodeState::Active),
            gc_runs: 0.into(),
            reconcile_calls: 0.into(),
            step_down_calls: 0.into(),
            promote_calls: 0.into(),
        }
    }
}
impl AgentAdmin for MockAgent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry()?.status)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        let gc = self.gc_runs.load(Ordering::Relaxed);
        let mut status: AgentStatus = de(
            r#"{"replica_id":"01010101010101010101010101010101","pool_id":"44444444444444444444444444444444","node_id":"agent-mock-1","rack":"rack-a","node_state":"active","role":"primary","group_id":"44444444444444444444444444444444","last_term":4,"last_order":120,"committed_order":120,"applied_order":118,"generation":9,"uptime_secs":300,"version":"0.1.0","rpc_addr":"127.0.0.1:7000","metrics_addr":null,"in_flight_maintenance":[],"disk":{"capacity_bytes":104857600,"committed_bytes":92274688,"reusable_bytes":20971520,"unallocated_bytes":12582912,"append_only":false,"oldest_pinned_snapshot_age_secs":2000,"pending_free_segments":4,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":85},"memory":{"budget_bytes":33554432,"used_bytes":4194304,"peak_bytes":8388608,"cache_bytes":2097152,"rss_bytes":16777216,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":95,"s3_fifo_misses_total":5,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0},"replication":{"group":"44444444444444444444444444444444","replica":"01010101010101010101010101010101","role":"primary","term":4,"committed_order":120,"applied_order":118,"fenced":false,"local_shards":6,"local_shard_bytes":2097152,"stripe_manifests":3,"peers":[{"replica":"02020202020202020202020202020202","node":"agent-phase6-2","reachable":false,"durable_order":110},{"replica":"03030303030303030303030303030303","node":"agent-phase6-3","reachable":false,"durable_order":115}],"last_reconcile":{"stripes_scanned":3,"stripes_healthy":2,"stripes_degraded":1,"stripes_unrecoverable":0,"stripes_repaired":0,"shards_repaired":0,"corrupt_shards_healed":0,"bytes_repaired":0,"brake_triggered":{"reason":"cluster_unhealthy_ratio_exceeded","unhealthy_nodes":2,"total_nodes":3,"limit_bps":3334}},"auto_seal":{"sealed_segments_total":5,"sealed_bytes_total":167772160,"skipped_insufficient_domains_total":1,"errors_total":0,"last_seal_unix_ms":1700000500000},"orphan_gc":{"pending_deletes":2,"deleted_remote_shards_total":4,"deleted_local_orphans_total":1,"reclaimed_shard_bytes_total":8388608,"reverse_scrub_runs_total":3}},"activity":{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}"#,
        );
        status.node_state = *self.node_state.lock().unwrap();
        status.rpc_addr = self.rpc_addr.lock().unwrap().clone();
        status.metrics_addr = self.metrics_addr.clone();
        status.disk.gc_runs_total = gc;
        status.disk.gc_reclaimed_bytes_total = gc * (4 << 20);
        Ok(AgentTelemetry {
            status,
            io: Default::default(),
            devices: de(
                r#"[{"id":0,"uuid":"abababababababababababababababab","path":"/var/lib/gamja/pool.img","error":null,"kind":"image","state":"ready","capacity_bytes":67108864,"observed_capacity_bytes":67108864,"committed_bytes":8388608,"pending_bytes":0,"logical_sector_bytes":4096,"physical_sector_bytes":4096}]"#,
            ),
        })
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.telemetry()?.status.replication)
    }
    fn trigger_online_gc(&self, r: OnlineGcRequest) -> Result<OnlineGcReport> {
        r.validate()?;
        let n = self.gc_runs.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(OnlineGcReport {
            ran: !r.dry_run,
            generation: 4 + n,
            free_segments: 1,
            retained_segments: 0,
            reclaimed_bytes: 4 << 20,
            detail: "ok".into(),
        })
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.reconcile_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ReconcileReport {
            stripes_scanned: 3,
            stripes_healthy: 3,
            ..Default::default()
        })
    }
    fn set_node_state(&self, r: NodeStateRequest) -> Result<NodeState> {
        r.validate()?;
        *self.node_state.lock().unwrap() = r.state;
        Ok(r.state)
    }
    fn planned_step_down(&self, r: StepDownRequest) -> Result<StepDownReply> {
        self.step_down_calls.fetch_add(1, Ordering::Relaxed);
        Ok(StepDownReply {
            fenced_term: r.expected_term,
            final_order: 120,
        })
    }
    fn promote_term(&self, r: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.promote_calls.fetch_add(1, Ordering::Relaxed);
        Ok(PromoteTermReply {
            term: r.new_term,
            leader: ReplicaId([1; 16]),
            durable_order: r.min_required_order,
        })
    }
    ret_stub! {
        fn seal_segment(SealSegmentRequest) -> Result<SealSegmentReport> = Default::default();
        fn analyze_capacity() -> Result<CapacityAnalysisDto> = Default::default();
        fn device_op(DeviceOpRequest) -> Result<DeviceOpOutcome> = DeviceOpOutcome { detail: "ok".into(), analysis: None, submitted: false };
    }
}

#[derive(Default)]
pub struct TableState {
    pub next_id: u64,
    pub by_name: BTreeMap<String, TableSchema>,
    pub by_id: BTreeMap<u64, TableSchema>,
    pub items: BTreeMap<u64, BTreeMap<String, Item>>,
    pub compactions: Vec<CompactVectorsReq>,
}
pub struct MockTableService {
    pub state: Arc<Mutex<TableState>>,
    pub group_id: ReplicaGroupId,
}
impl MockTableService {
    pub fn seeded_docs_vec() -> Arc<Self> {
        let s: TableSchema = de(
            r#"{"id":7,"name":"docs-vec","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":128,"metric":"Cosine","quantization":"Int8Scalar","nlist":8}],"sparse_indexes":[{"name":"bm25_body","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"pl_tenant","attribute":"tenant","field_type":"Keyword"},{"name":"pl_tags","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_colbert","attribute":"tok_embs","dimensions":128,"metric":"Dot","compression":"RaBitQ4"}],"ttl":{"attr_name":"ttl","enabled":true},"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000}"#,
        );
        let mut st = TableState {
            next_id: 8,
            ..Default::default()
        };
        st.by_name.insert(s.name.clone(), s.clone());
        st.by_id.insert(7, s);
        Arc::new(Self {
            state: Arc::new(Mutex::new(st)),
            group_id: ReplicaGroupId([0x44; 16]),
        })
    }
    fn first_item(&self, tid: u64, fb: &str) -> Item {
        self.state
            .lock()
            .unwrap()
            .items
            .get(&tid)
            .and_then(|m| m.values().next().cloned())
            .unwrap_or_else(|| BTreeMap::from([("pk".into(), AttributeValue::S(fb.into()))]))
    }
}
fn rk_item(s: &TableSchema, it: &Item) -> String {
    let f = |n: &str| it.get(n).map(|v| format!("{v:?}")).unwrap_or_default();
    let sk = s
        .key_schema
        .sort_key
        .as_ref()
        .map_or(String::new(), |k| f(&k.name));
    format!("{}|{sk}", f(&s.key_schema.partition_key.name))
}
fn rk_tk(k: &TableKey) -> String {
    let sa = |s: &KeyScalar| match s {
        KeyScalar::String(v) => format!("S({v:?})"),
        KeyScalar::Number(v) => format!("N({v:?})"),
        KeyScalar::Binary(v) => format!("B({v:?})"),
    };
    format!("{}|{}", sa(&k.pk), k.sk.as_ref().map_or(String::new(), sa))
}
impl TablePort for MockTableService {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.state.lock().unwrap();
        let s = g.by_id.get(&r.table_id.0).cloned().ok_or(Error::NotFound)?;
        let k = rk_item(&s, &r.item);
        Ok(PutItemResp {
            attributes: g
                .items
                .entry(r.table_id.0)
                .or_default()
                .insert(k, r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        let g = self.state.lock().unwrap();
        Ok(GetItemResp {
            item: g
                .items
                .get(&r.table_id.0)
                .and_then(|m| m.get(&rk_tk(&r.key)))
                .cloned(),
        })
    }
    fn update_item(&self, r: &UpdateItemReq) -> Result<UpdateItemResp> {
        let mut g = self.state.lock().unwrap();
        let e = g
            .items
            .get_mut(&r.table_id.0)
            .and_then(|m| m.get_mut(&rk_tk(&r.key)))
            .ok_or(Error::NotFound)?;
        for (i, nm) in r.update.expr_attr_names.values().enumerate() {
            if let Some(v) = r
                .update
                .expr_attr_values
                .get(&format!(":u{i}"))
                .or_else(|| r.update.expr_attr_values.get(&format!(":v{i}")))
            {
                e.insert(nm.clone(), v.clone());
            }
        }
        Ok(UpdateItemResp {
            attributes: (!matches!(r.return_values, ReturnValues::None)).then(|| e.clone()),
        })
    }
    fn delete_item(&self, r: &DeleteItemReq) -> Result<DeleteItemResp> {
        let mut g = self.state.lock().unwrap();
        Ok(DeleteItemResp {
            attributes: g
                .items
                .get_mut(&r.table_id.0)
                .and_then(|m| m.remove(&rk_tk(&r.key))),
        })
    }
    fn table_metrics(&self, tid: TableId) -> Result<TableMetricsSnapshot> {
        let g = self.state.lock().unwrap();
        if !g.by_id.contains_key(&tid.0) {
            return Err(Error::NotFound);
        }
        let n = g.items.get(&tid.0).map_or(250, |m| m.len() as u64);
        Ok(de(&format!(
            r#"{{"table_id":{},"item_count":{n},"total_bytes":65536,"read_ops_total":40,"write_ops_total":12,"vector_queries_total":18,"cdc_events_pending":3,"captured_at_ms":1700000123000}}"#,
            tid.0
        )))
    }
    ret_stub! {
        fn query(&QueryReq) -> Result<QueryResp> = QueryResp { items: vec![], scanned_count: 0, last_evaluated_key: None };
        fn scan(&ScanReq) -> Result<ScanResp> = ScanResp { items: vec![], scanned_count: 0, last_evaluated_key: None };
        fn batch_get(&BatchGetReq) -> Result<BatchGetResp> = BatchGetResp { tables: vec![] };
        fn batch_write(&BatchWriteReq) -> Result<BatchWriteResp> = BatchWriteResp { unprocessed: vec![] };
        fn transact_write(&TransactWriteReq) -> Result<TransactWriteResp> = TransactWriteResp { committed_at_ms: 1 };
        fn prepare_transact_item(&PrepareTransactReq) -> Result<PrepareTransactResp> = PrepareTransactResp { prepared: true };
        fn commit_transact(&CommitTransactReq) -> Result<()> = ();
        fn abort_transact(&AbortTransactReq) -> Result<()> = ();
    }
}
impl VectorSearchPort for MockTableService {
    ret_stub! { fn vector_query(&VectorQueryReq) -> Result<VectorQueryResp> = VectorQueryResp { hits: vec![], probed_lists: 0 }; }
    fn compact_vectors(&self, r: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.state.lock().unwrap().compactions.push(r.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        let ep = if r.payload_filter.is_some() {
            "PayloadPreFilterExact"
        } else {
            "HybridRrf"
        };
        let item = r
            .include_item
            .then(|| self.first_item(r.table_id.0, "doc-1"));
        let plan = if r.explain {
            format!(r#"{{"execution_path":"{ep}","estimated_candidates":24,"selectivity_bps":75}}"#)
        } else {
            "null".into()
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-1"}},"sk":{{"Number":"1"}}}},"item":{},"score":0.0328,"dense_rank":1,"sparse_rank":2}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let item = r
            .include_item
            .then(|| self.first_item(r.table_id.0, "doc-mv"));
        let plan = if r.explain {
            r#"{"execution_path":"MultiVectorMaxSim","estimated_candidates":16,"selectivity_bps":1000}"#
        } else {
            "null"
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-mv"}},"sk":{{"Number":"2"}}}},"item":{},"score":0.914}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
}
impl PartitionDirectoryPort for MockTableService {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        self.state
            .lock()
            .unwrap()
            .by_id
            .get(&id.0)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        self.state
            .lock()
            .unwrap()
            .by_name
            .get(n.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        if !self.state.lock().unwrap().by_id.contains_key(&tid.0) {
            return Err(Error::NotFound);
        }
        Ok(de(&format!(
            r#"{{"table_id":{},"epoch":1,"partitions":[{{"id":101,"table_id":{},"start_key":[],"end_key":null,"group_id":"{}","epoch":1}}]}}"#,
            tid.0,
            tid.0,
            self.group_id.to_hex()
        )))
    }
    fn route_key(&self, tid: TableId, _: &[u8]) -> Result<PartitionRange> {
        Ok(self.get_directory(tid)?.partitions.remove(0))
    }
}
impl StreamConsumerPort for MockTableService {
    ret_stub! { fn poll_cdc(&PollCdcReq) -> Result<PollCdcResp> = PollCdcResp { records: vec![], high_watermark: 0 }; fn ack_cdc(&AckCdcReq) -> Result<()> = (); }
}

pub struct MockTableMetricsSource(pub TableTelemetryMetrics);
impl MetricsSource for MockTableMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            ready: true,
            fenced: false,
            node_state: NodeState::Active,
            telemetry: None,
            rpc: None,
            table: Some(self.0.clone()),
        }
    }
}

pub struct MockFilesService {
    dataset: u64,
    attrs: BTreeMap<u64, FileAttributes>,
    dirs: Mutex<BTreeMap<(u64, String), u64>>,
}
impl MockFilesService {
    pub fn new(dataset: u64) -> Self {
        let mk = |i, k: &str, sz| {
            de::<FileAttributes>(&format!(
                r#"{{"inode":{i},"generation":1,"kind":"{k}","size":{sz},"mode":420,"uid":0,"gid":0,"nlink":1,"change":1,"atime":{{"seconds":0,"nanos":0}},"mtime":{{"seconds":1700000000,"nanos":0}},"ctime":{{"seconds":0,"nanos":0}},"exclusive_verifier":null}}"#
            ))
        };
        Self {
            dataset,
            attrs: BTreeMap::from([
                (1, mk(1, "directory", 0)),
                (2, mk(2, "directory", 0)),
                (3, mk(3, "file", 16)),
            ]),
            dirs: Mutex::new(BTreeMap::from([
                ((1, "notes".into()), 2),
                ((2, "v1.txt".into()), 3),
            ])),
        }
    }
}
impl FilesMetaPort for MockFilesService {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: [2; 16],
            root: 1,
            dataset: self.dataset,
            write_batch_limit: None,
        })
    }
    fn getattr(&self, ino: u64) -> FilesResult<FileAttributes> {
        self.attrs.get(&ino).cloned().ok_or(FilesError::NotFound)
    }
    fn lookup(&self, dir: u64, nm: &str) -> FilesResult<u64> {
        self.dirs
            .lock()
            .unwrap()
            .get(&(dir, nm.into()))
            .copied()
            .ok_or(FilesError::NotFound)
    }
    fn rename_checked(
        &self,
        fd: u64,
        fnm: &str,
        td: u64,
        tnm: &str,
        _: EntryCondition,
        _: EntryCondition,
    ) -> FilesResult<()> {
        let mut g = self.dirs.lock().unwrap();
        let ino = g.remove(&(fd, fnm.into())).ok_or(FilesError::NotFound)?;
        g.insert((td, tnm.into()), ino);
        Ok(())
    }
    ret_stub! {
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = DirPage { entries: vec![], eof: true };
        fn readdir_names(u64, Option<&str>, usize) -> FilesResult<DirPage> = DirPage { entries: vec![], eof: true };
        fn open(u64) -> FilesResult<()> = (); fn close(u64) -> FilesResult<()> = ();
    }
    stub_err! { FilesError::NotFound; fn parent(u64) -> FilesResult<u64>; fn readlink(u64) -> FilesResult<String>; }
    stub_err! { FilesError::ReadOnly;
        fn create(u64, &str, FileKind, &FileSetAttributes, Option<[u8; 8]>) -> FilesResult<u64>;
        fn remove(u64, &str) -> FilesResult<()>; fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()>;
        fn rename(u64, &str, u64, &str) -> FilesResult<()>; fn setattr(u64, &FileSetAttributes) -> FilesResult<()>;
        fn link(u64, u64, &str) -> FilesResult<()>;
    }
}
impl FilesIoPort for MockFilesService {
    stub_err! { FilesError::NotFound; fn read(u64, u64, &mut [u8]) -> FilesResult<usize>; fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize>; }
    stub_err! { FilesError::ReadOnly;
        fn commit(u64, u64, u32) -> FilesResult<()>; fn write(u64, u64, &[u8]) -> FilesResult<usize>;
        fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize>;
        fn replace_file(u64, &str, EntryCondition, &[u8], Option<&[contracts::FileProperty]>, &mut dyn Read) -> FilesResult<FileAttributes>;
    }
    stub_err! { WriteGroupError::Failed { error: FilesError::ReadOnly }; fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError>; }
}
impl FilesPropertyPort for MockFilesService {
    ret_stub! { fn properties_get(u64) -> FilesResult<Vec<contracts::FileProperty>> = vec![]; }
    stub_err! { FilesError::ReadOnly; fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes>; }
    stub_err! { FilesError::NotFound; fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>; }
}
impl FilesTreePort for MockFilesService {
    ret_stub! { fn tree_epoch() -> FilesResult<u64> = 1; }
    stub_err! { FilesError::ReadOnly; fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes>; }
}

pub fn principal_hook_tag(p: &str) -> String {
    Sha256::digest(p.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub mod rs256 {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";
    pub const SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";
    fn from_be(b: &[u8; 256]) -> [u64; 32] {
        std::array::from_fn(|i| u64::from_be_bytes(b[248 - i * 8..256 - i * 8].try_into().unwrap()))
    }
    fn reduce(r: &mut [u64; 33], m: &[u64; 32]) {
        if r[32] == 0
            && (0..32)
                .rev()
                .find_map(|i| (r[i] != m[i]).then(|| r[i] < m[i]))
                .unwrap_or(false)
        {
            return;
        }
        let mut bor = 0u128;
        for i in 0..32 {
            let d = u128::from(r[i]).wrapping_sub(u128::from(m[i]) + bor);
            r[i] = d as u64;
            bor = (d >> 127) & 1;
        }
        r[32] = r[32].wrapping_sub(bor as u64);
    }
    fn mont(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32], n0: u64) -> [u64; 32] {
        let mut t = [0u64; 34];
        for &ai in a {
            let mut c = 0u128;
            for j in 0..32 {
                let s = u128::from(t[j]) + u128::from(ai) * u128::from(b[j]) + c;
                t[j] = s as u64;
                c = s >> 64;
            }
            let s = u128::from(t[32]) + c;
            (t[32], t[33]) = (s as u64, (s >> 64) as u64);
            let k = t[0].wrapping_mul(n0);
            let mut c = (u128::from(t[0]) + u128::from(k) * u128::from(m[0])) >> 64;
            for j in 1..32 {
                let s = u128::from(t[j]) + u128::from(k) * u128::from(m[j]) + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = u128::from(t[32]) + c;
            (t[31], t[32], t[33]) = (s as u64, t[33] + (s >> 64) as u64, 0);
        }
        let mut rem: [u64; 33] = t[..33].try_into().unwrap();
        reduce(&mut rem, m);
        rem[..32].try_into().unwrap()
    }
    pub fn sign_jwt(claims: &str, kid: &str) -> String {
        type RsaParams = ([u64; 32], [u64; 32], [u64; 32], [u64; 32], u64);
        static PARAMS: std::sync::OnceLock<RsaParams> = std::sync::OnceLock::new();
        let (n, d, r1, r2, n0) = PARAMS.get_or_init(|| {
            let hx = |h: &str| {
                from_be(&std::array::from_fn(|i| {
                    u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
                }))
            };
            let (n, d, mut inv, mut rem, mut r1) =
                (hx(N_HEX), hx(D_HEX), 1u64, [0u64; 33], [0u64; 32]);
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
            }
            rem[0] = 1;
            for step in 0..4096 {
                let mut c = 0u64;
                for r in &mut rem {
                    let nx = (*r >> 63) & 1;
                    *r = (*r << 1) | c;
                    c = nx;
                }
                reduce(&mut rem, &n);
                if step == 2047 {
                    r1.copy_from_slice(&rem[..32]);
                }
            }
            (n, d, r1, rem[..32].try_into().unwrap(), inv.wrapping_neg())
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#)),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut em = [0xffu8; 256];
        (em[0], em[1], em[204]) = (0, 1, 0);
        em[205..224].copy_from_slice(&[
            48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32,
        ]);
        em[224..].copy_from_slice(&Sha256::digest(input.as_bytes()));
        let (mut acc, mut cur) = (*r1, mont(&from_be(&em), r2, n, *n0));
        for limb in d {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mont(&acc, &cur, n, *n0);
                }
                cur = mont(&cur, &cur, n, *n0);
            }
        }
        let mut one = [0u64; 32];
        one[0] = 1;
        let out = mont(&acc, &one, n, *n0);
        let mut sig = [0u8; 256];
        out.iter()
            .enumerate()
            .for_each(|(i, v)| sig[248 - i * 8..256 - i * 8].copy_from_slice(&v.to_be_bytes()));
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

pub type WebhookReceived = Arc<Mutex<Vec<(Option<String>, String)>>>;
pub type CapturedApRequests = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

pub async fn start_mock_webhook_server(
    rx: WebhookReceived,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_http(false, move |req| {
        let rx = rx.clone();
        async move {
            let sig = req
                .headers()
                .get("x-gamja-signature-256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            rx.lock()
                .unwrap()
                .push((sig, String::from_utf8_lossy(&body).into_owned()));
            Response::new(Full::new(Bytes::from_static(b"ok")))
        }
    })
    .await
}

pub async fn start_mock_autopilot_server(
    token: &'static str,
    cap: CapturedApRequests,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_http(false, move |req| {
        let cap = cap.clone();
        async move {
            if req.headers().get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {token}")) { return json_http(401, r#"{"error":"unauthorized"}"#.into()); }
            let (m, path) = (req.method().clone(), req.uri().path().to_owned());
            let actor = req.headers().get("x-gamja-actor").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
            cap.lock().unwrap().push((m.to_string(), path.clone(), actor.clone(), body.clone()));
            let act = actor.as_deref().unwrap_or("admin");
            let (st, out): (u16, String) = match (m, path.as_str()) {
                (Method::GET, "/v1/autopilot/status") => (200, r#"{"configured":true,"enabled":true,"native_decision_enabled":true,"llm_enabled":true,"mode":"assisted","tier2_approval_mode":"auto_approve","circuit_breaker":{"count":0,"limit":12,"remaining":12,"tripped":false},"provider":"openai_compat","fast_model":"qwen2.5-7b","deep_model":"qwen2.5-32b","coalesce_window_secs":60,"incidents":[],"cards":[],"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"prescriptions_count":1,"pending_count":0,"audit_entries":[],"audit_head_hash":"0123456789abcdef","chain_valid":true}"#.into()),
                (Method::GET, "/v1/autopilot/prescriptions") => (200, r#"{"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"total":1}"#.into()),
                (Method::POST, "/v1/autopilot/decide") => (200, r#"{"prescription":{"prescription_id":"rx-000002","incident_id":"d1","rule_id":"r2","title":"Sub-quorum","root_cause":"Quorum","confidence_pct":94,"tier":"tier2","recommended_action":"force_failover","rollback_hint":"Step","status":"pending_approval","approval_card_id":"card-000001","audit_seq":2,"created_at_ms":1700000001000},"executed_tier1":[],"blocked_cards":[{"card_id":"card-000001"}],"suppressed_by_maintenance":false}"#.into()),
                (Method::POST, "/v1/autopilot/tickets") => (200, r#"{"configured":true,"outcome":{"Completed":{"blocked_cards":[{"card_id":"card-000001"}]}},"pending_count":1,"chain_valid":true}"#.into()),
                (Method::POST, "/v1/autopilot/ask") => (200, r#"{"configured":true,"mode":"enabled","model_used":"qwen2.5-7b","escalated_to_deep":false,"steps_taken":2,"step_cap_reached":false,"answer":"Standalone gamja-autopilot diagnosed NVMe queue depth.","rejected_forbidden_tools":[],"blocked_cards":[],"scrub_report":{"total_redactions":1}}"#.into()),
                (Method::POST, "/v1/autopilot/approvals/card-000001/approve") => (200, format!(r#"{{"card":{{"card_id":"card-000001","status":"approved","decided_by":"{act}"}},"execution_result":"approved","chain_valid":true}}"#)),
                (Method::POST, "/v1/autopilot/approvals/card-000002/reject") => (200, format!(r#"{{"card":{{"card_id":"card-000002","status":"rejected","decided_by":"{act}"}},"chain_valid":true}}"#)),
                (Method::POST, "/v1/autopilot/mode") => match serde_json::from_str::<Value>(&body).unwrap_or_default()["mode"].as_str().unwrap_or("auto_approve") {
                    m @ ("auto_approve" | "advisory" | "manual_only") => (200, format!(r#"{{"tier2_approval_mode":"{m}","circuit_breaker":{{"count":1,"limit":12,"remaining":11,"tripped":false}}}}"#)),
                    _ => (400, r#"{"error":"invalid"}"#.into()),
                },
                _ => (404, r#"{"error":"not_found"}"#.into()),
            };
            json_http(st, out)
        }
    }).await
}

pub struct MockOidcMode {
    pub sub: String,
    pub gamja_role: String,
    pub nonce: Option<String>,
}
pub async fn start_mock_oidc_idp(
    mode: Arc<Mutex<MockOidcMode>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let iss_cell: Arc<std::sync::OnceLock<String>> = Default::default();
    let ic = iss_cell.clone();
    let (addr, h) = spawn_http(true, move |req| {
        let (ic, mode) = (ic.clone(), mode.clone());
        async move {
            let (iss, path, q) = (ic.get().unwrap().as_str(), req.uri().path().to_owned(), req.uri().query().unwrap_or("").to_owned());
            match path.as_str() {
                "/.well-known/openid-configuration" => json_http(200, format!(r#"{{"issuer":"{iss}","authorization_endpoint":"{iss}/authorize","token_endpoint":"{iss}/token","jwks_uri":"{iss}/jwks","code_challenge_methods_supported":["S256"]}}"#)),
                "/jwks" | "/openid/v1/jwks" => json_http(200, format!(r#"{{"keys":[{{"kty":"RSA","kid":"rsa-test-1","alg":"RS256","use":"sig","n":"{}","e":"{}"}}]}}"#, rs256::N_B64, rs256::E_B64)),
                "/authorize" => {
                    let p: BTreeMap<String, String> = url::form_urlencoded::parse(q.as_bytes()).into_owned().collect();
                    mode.lock().unwrap().nonce = p.get("nonce").cloned();
                    let st: String = url::form_urlencoded::byte_serialize(p.get("state").map_or("", String::as_str).as_bytes()).collect();
                    Response::builder().status(302).header("location", format!("{}?code=mock-auth-code&state={st}", p.get("redirect_uri").map_or("", String::as_str))).body(Full::new(Bytes::new())).unwrap()
                }
                "/token" => {
                    let _ = req.into_body().collect().await;
                    let (now, s) = (unix_now_secs(), mode.lock().unwrap());
                    let claims = format!(r#"{{"iss":"{iss}","sub":"{}","aud":"console-client","iat":{},"exp":{},"nonce":"{}","gamja_role":"{}","email":"{}@example.com"}}"#, s.sub, now - 1, now + 600, s.nonce.as_deref().unwrap_or(""), s.gamja_role, s.sub);
                    json_http(200, format!(r#"{{"id_token":"{}"}}"#, rs256::sign_jwt(&claims, "rsa-test-1")))
                }
                _ => json_http(404, "{}".into()),
            }
        }
    }).await;
    let issuer = format!("http://{addr}");
    let _ = iss_cell.set(issuer.clone());
    (issuer, h)
}

pub struct Session {
    pub client: reqwest::Client,
    pub origin: String,
    pub cookie: String,
    pub csrf: String,
    pub principal: String,
    pub info: Value,
}
impl Session {
    pub fn anon() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }
    fn from_info(client: reqwest::Client, origin: &str, cookie: String, info: Value) -> Self {
        let (csrf, principal) = (
            info["csrf_token"].as_str().unwrap().into(),
            info["principal"].as_str().unwrap_or("admin").into(),
        );
        Self {
            client,
            origin: origin.into(),
            cookie,
            csrf,
            principal,
            info,
        }
    }
    fn cookies(r: &reqwest::Response) -> Vec<String> {
        r.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap().into())
            .collect()
    }
    pub async fn login_local(origin: &str, pw: &str) -> Self {
        let c = Self::anon();
        let r = c
            .post(format!("{origin}/auth/local/login"))
            .header("Origin", origin)
            .header("content-type", "application/json")
            .body(format!(r#"{{"username":"admin","password":"{pw}"}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let ck = Self::cookies(&r).remove(0);
        Self::from_info(c, origin, ck, r.json().await.unwrap())
    }
    pub async fn login_oidc(origin: &str) -> Self {
        let c = Self::anon();
        let r1 = c
            .get(format!("{origin}/auth/oidc/start"))
            .send()
            .await
            .unwrap();
        let r2 = c
            .get(r1.headers()["location"].to_str().unwrap())
            .send()
            .await
            .unwrap();
        let r3 = c
            .get(r2.headers()["location"].to_str().unwrap())
            .header("Cookie", Self::cookies(&r1).join("; "))
            .send()
            .await
            .unwrap();
        assert!(r1.status() == 302 && r2.status() == 302 && r3.status() == 200);
        let ck = Self::cookies(&r3)
            .into_iter()
            .find(|s| s.starts_with("gamja_session="))
            .unwrap();
        let info = c
            .get(format!("{origin}/auth/session"))
            .header("Cookie", &ck)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Self::from_info(c, origin, ck, info)
    }
    pub async fn req(
        &self,
        m: reqwest::Method,
        path: &str,
        origin: Option<&str>,
        csrf: Option<&str>,
        body: Option<&str>,
    ) -> reqwest::Response {
        let mut r = self
            .client
            .request(m, format!("{}{path}", self.origin))
            .header("Cookie", &self.cookie);
        if let Some(o) = origin {
            r = r.header("Origin", o);
        }
        if let Some(c) = csrf {
            r = r.header("X-CSRF-Token", c);
        }
        if let Some(b) = body {
            r = r
                .header("content-type", "application/json")
                .body(b.to_owned());
        }
        r.send().await.unwrap()
    }
    pub async fn send(&self, m: reqwest::Method, p: &str, b: Option<&str>) -> reqwest::Response {
        self.req(m, p, Some(&self.origin), Some(&self.csrf), b)
            .await
    }
    pub async fn get(&self, p: &str) -> reqwest::Response {
        self.send(reqwest::Method::GET, p, None).await
    }
    pub async fn post(&self, p: &str, b: &str) -> reqwest::Response {
        self.send(reqwest::Method::POST, p, Some(b)).await
    }
    async fn req_j(&self, m: reqwest::Method, p: &str, b: Option<&str>) -> Value {
        let r = self.send(m.clone(), p, b).await;
        let (s, t) = (r.status(), r.text().await.unwrap());
        assert_eq!(s, 200, "{m} {p}: {t}");
        j(&t)
    }
    pub async fn get_j(&self, p: &str) -> Value {
        self.req_j(reqwest::Method::GET, p, None).await
    }
    pub async fn post_j(&self, p: &str, b: &str) -> Value {
        self.req_j(reqwest::Method::POST, p, Some(b)).await
    }
    pub async fn post_raw(&self, p: &str, o: Option<&str>, c: Option<&str>, b: &str) -> u16 {
        self.req(reqwest::Method::POST, p, o, c, Some(b))
            .await
            .status()
            .as_u16()
    }
    pub async fn exec_op(&self, op: &str) -> Value {
        let pv = self
            .post_j(
                "/console/api/admin/ops/preview",
                &format!(r#"{{"op":{op}}}"#),
            )
            .await;
        self.post_j(
            "/console/api/admin/ops",
            &format!(
                r#"{{"op":{op},"confirmation_token":"{}","confirm_target":"{}"}}"#,
                pv["confirmation_token"].as_str().unwrap(),
                pv["expected_confirmation"].as_str().unwrap()
            ),
        )
        .await
    }
    pub async fn run_cases(&self, spec: &str) {
        for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut p = line.split(" | ");
            let (m, path) = p.next().unwrap().split_once(' ').unwrap();
            let codes: Vec<u16> = p
                .next()
                .unwrap()
                .split('|')
                .map(|c| c.parse().unwrap())
                .collect();
            let r = self
                .send(
                    m.parse().unwrap(),
                    path,
                    p.next().filter(|s| !s.is_empty() && *s != "-"),
                )
                .await;
            let (st, txt) = (r.status().as_u16(), r.text().await.unwrap());
            assert!(
                codes.contains(&st),
                "{m} {path}: got {st}, expected {codes:?}: {txt}"
            );
            if let Some(e) = p.next().filter(|s| !s.is_empty()) {
                assert_subset(&j(&txt), &j(e));
            }
        }
    }
}

async fn start_console(
    dir: &std::path::Path,
    pw: &str,
    rbac: Option<auth::rbac::Settings>,
    metrics_bind: Option<SocketAddr>,
    with_ep: bool,
    ap: Option<(SocketAddr, &str)>,
    bootstrap: BootstrapSettings,
) -> (ConsoleNode, String) {
    let bind = free_addr();
    let origin = format!("http://{bind}");
    let reg_roles = if with_ep {
        de(
            r#"[{"name":"u","enabled":true,"allow_any_authenticated":true,"catalog":true,"repositories":[{"repository":"*","pull":true,"push":true,"delete":false}]}]"#,
        )
    } else {
        vec![]
    };
    let ep = |s: &str| with_ep.then(|| format!("https://{s}.wave25.test"));
    let cfg = ConsoleConfig {
        bind,
        metrics_bind,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        s3_endpoint: ep("s3"),
        table_endpoint: ep("table"),
        registry_endpoint: ep("registry"),
        webdav_endpoint: ep("webdav"),
        registry_roles: reg_roles,
        autopilot_url: ap.map(|(a, _)| format!("http://{a}")),
        autopilot_api_token: ap.map(|(_, t)| t.into()),
        auth: AuthSettings {
            bootstrap_admin_password: Some(pw.into()),
            rbac,
            ..Default::default()
        },
        bootstrap: Some(bootstrap),
        ..Default::default()
    };
    (ConsoleNode::start(cfg).await.unwrap(), origin)
}

pub struct DirectHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNode,
    pub rpc_server: ServerHandle,
    pub agent: Arc<MockAgent>,
    pub origin: String,
}
impl DirectHarness {
    pub async fn start(
        pw: &str,
        metrics_bind: Option<SocketAddr>,
        agent_metrics: Option<String>,
        table_svc: Option<Arc<MockTableService>>,
        ap: Option<(SocketAddr, &str)>,
    ) -> Result<Self> {
        let (dir, agent) = (
            tempfile::tempdir()?,
            Arc::new(MockAgent::new(agent_metrics)),
        );
        let mut sc = ServerConfig::loopback(0, AGENT_TOKEN);
        (sc.allow_console_admin, sc.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", Arc::new(MemObjects::default()))
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            );
        let sts = StateServices::new()
            .with_namespace("identity", Arc::new(MemState::default()))
            .with_namespace("web-multipart", Arc::new(MemState::default()));
        let mut svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_state(sts)
            .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
            .with_agent_admin(agent.clone());
        if let Some(t) = table_svc {
            svcs = svcs.with_table(
                TableServices::new(t.clone())
                    .with_vector(t.clone())
                    .with_directory(t.clone())
                    .with_stream(t),
            );
        }
        let rpc_server = start_multiplex(sc, svcs)?;
        *agent.rpc_addr.lock().unwrap() = rpc_server.address().to_string();
        let boot = BootstrapSettings {
            node_id: Some("console-test".into()),
            agent_addr: Some(rpc_server.address().to_string()),
            agent_token: Some(AGENT_TOKEN.into()),
            ..Default::default()
        };
        let (node, origin) =
            start_console(dir.path(), pw, None, metrics_bind, false, ap, boot).await;
        Ok(Self {
            _dir: dir,
            node,
            rpc_server,
            agent,
            origin,
        })
    }
    pub async fn shutdown(self) -> Result<()> {
        self.node.shutdown().await?;
        self.rpc_server.shutdown()
    }
}

pub struct TlsClusterHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNode,
    pub agent_srv: ServerHandle,
    pub ctrl_srv: ServerHandle,
    pub origin: String,
    pub objects: Arc<MemObjects>,
    pub web_state: Arc<MemState>,
    pub files: Arc<MockFilesService>,
    pub dlq: Arc<Mutex<Vec<HookDlqEntry>>>,
}
impl TlsClusterHarness {
    pub async fn start(
        pw: &str,
        rbac: auth::rbac::Settings,
        webhook_url: Option<String>,
        with_ep: bool,
    ) -> Result<Self> {
        let dir = tempfile::tempdir().unwrap();
        let (ca_mat, ca) = CaAuthority::generate("test-ca", unix_now_secs())?;
        let (ca_pem, mut serial) = (ca_mat.cert_pem.into_bytes(), 100u64);
        let mut sign = |role, node_id| -> Result<(Vec<u8>, Vec<u8>)> {
            let kp = generate_keypair_and_pop(|_| b"pop".to_vec())?;
            serial += 1;
            let spec = LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: unix_now_secs(),
                ttl_secs: 3600,
            };
            Ok((
                ca.sign_leaf(&spec)?.cert_pem.into_bytes(),
                kp.key_pem.as_bytes().to_vec(),
            ))
        };
        let ((cc, ck), (ac, ak), (nc, nk)) = (
            sign(PeerRole::Controller, "ctrl-1")?,
            sign(PeerRole::Agent, "agent-1")?,
            sign(PeerRole::Console, "console-tls")?,
        );
        let pki_dir = dir.path().join("pki");
        std::fs::create_dir_all(&pki_dir)?;
        for (f, b) in [("ca.crt", &ca_pem), ("tls.crt", &nc), ("tls.key", &nk)] {
            std::fs::write(pki_dir.join(f), b)?;
        }

        let (objects, web_state, reg_state) = (
            Arc::new(MemObjects::default()),
            Arc::new(MemState::default()),
            Arc::new(MemState::default()),
        );
        reg_state.save("control", br#"{"version":1,"uploads":0,"bytes":0}"#)?;
        let catalog = Arc::new(MemCatalog(Mutex::new(vec![
            MemCatalog::ctr(CK::Bucket, "bucket-a", 11, 1),
            MemCatalog::ctr(CK::Bucket, "bucket-b", 12, 2),
            MemCatalog::ctr(CK::Share, "share-a", 21, 3),
            MemCatalog::ctr(CK::Share, "share-b", 22, 4),
        ])));
        objects.put_object_bytes(
            DatasetId(11),
            "hello.txt",
            b"s3-obj",
            ObjectCondition::Any,
            b"",
        )?;
        objects.put_object_bytes(
            DatasetId(21),
            "notes/v1.txt",
            b"file",
            ObjectCondition::Any,
            b"",
        )?;

        let (files, group1, rep1) = (
            Arc::new(MockFilesService::new(21)),
            ReplicaGroupId([1; 16]),
            ReplicaId([1; 16]),
        );
        let ts = Arc::new(Mutex::new(TableState {
            next_id: 1,
            ..Default::default()
        }));
        let tsvc = Arc::new(MockTableService {
            state: ts.clone(),
            group_id: group1,
        });
        let mut ag_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
        (ag_cfg.allow_console_admin, ag_cfg.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", objects.clone())
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            )
            .with_scope("protocol:registry", Arc::new(MemObjects::default()));
        let mut sts = StateServices::new()
            .with_namespace("web-multipart", web_state.clone())
            .with_namespace("registry", reg_state);
        for ns in ["identity", "branches", "projections", "autorag"] {
            sts = sts.with_namespace(ns, Arc::new(MemState::default()));
        }
        let tbls = TableServices::new(tsvc.clone())
            .with_vector(tsvc.clone())
            .with_directory(tsvc.clone())
            .with_stream(tsvc);
        let ag_svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_state(sts)
            .with_catalog(CatalogServices::new(catalog))
            .with_files(FilesServices::single(files.clone()))
            .with_agent_admin(Arc::new(MockAgent::new(None)))
            .with_table(tbls);
        let agent_srv = start_multiplex_tls(ag_cfg, ag_svcs, &ac, &ak, &ca_pem)?;

        let hooks: Arc<Mutex<Vec<HookConfig>>> = Arc::new(Mutex::new(webhook_url.map(|u| de(&format!(r#"{{"id":"admin-global-hook","name":"Admin","preset":"webhook","url":{},"secret_masked":null,"enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}"#, to_j(&u)))).into_iter().collect()));
        let dlq: Arc<Mutex<Vec<HookDlqEntry>>> = Arc::new(Mutex::new(de(
            r#"[{"entry_id":"dlq-admin","hook_id":"admin-global-hook","event":{"specversion":"1.0","id":"evt-a","source":"gamja/ctrl","type":"cluster.degraded","time_ms":1700000000000,"subject":"cluster:main","severity":"warning","data":{}},"attempts":3,"last_error":"500","last_http_status":500,"failed_at_ms":1700000000100}]"#,
        )));
        let agents_list: Vec<AgentRecord> = de(&format!(
            r#"[{{"replica_id":"{}","pool_id":"pool-a","node_id":"agent-1","rack":"rack-1","rpc_addr":"{}","role":"primary","node_state":"active","last_heartbeat_ms":1}}]"#,
            rep1.to_hex(),
            agent_srv.address()
        ));
        let groups_list: Vec<ReplicaGroupRecord> = de(&format!(
            r#"[{{"group_id":"{}","leader_replica":"{}","term":1,"members":["{}"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false}}]"#,
            group1.to_hex(),
            rep1.to_hex(),
            rep1.to_hex()
        ));
        let (auth_cfg, shield) = (
            Arc::new(Mutex::new(contracts::ops::ExternalAuthConfig::default())),
            Arc::new(Mutex::new(contracts::security_shield::ShieldStatusReply {
                policy: Default::default(),
                active_worm_locks: vec![],
                quarantined_principals: vec![],
                suspected_alerts_total: 0,
            })),
        );

        let dlq_c = dlq.clone();
        let ctrl_handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let (agents, groups, ts, hooks, dlq, auth_cfg, shield) = (
                agents_list.clone(),
                groups_list.clone(),
                ts.clone(),
                hooks.clone(),
                dlq_c.clone(),
                auth_cfg.clone(),
                shield.clone(),
            );
            Box::pin(async move {
                fn ok<T: serde::Serialize>(v: &T) -> Chr {
                    Chr::json(200, serde_json::to_vec(v).unwrap())
                }
                let nf = || Chr::json(404, br#"{"error":"not found"}"#.to_vec());
                let mk_dir = |tid| PartitionDirectorySnapshot {
                    table_id: tid,
                    epoch: 1,
                    partitions: vec![PartitionRange {
                        id: PartitionId(1),
                        table_id: tid,
                        start_key: vec![],
                        end_key: None,
                        group_id: group1,
                        epoch: 1,
                    }],
                };
                let z32 = [0u8; 32];
                match req.path.as_str() {
                    "/v1/ctrl/discover" => ok(&json!({"revision":1,"leader_id":rep1,"leader_addr":"https://127.0.0.1:7443","controller_seeds":[],"agents":agents,"replica_groups":groups})),
                    "/v1/ctrl/cluster/snapshot" => ok(&json!({"cluster_id":"tls-cluster","revision":1,"term":1,"committed_order":1,"applied_order":1,"leader_id":rep1,"leader_addr":"https://127.0.0.1:7443","quorum_size":1,"controllers":[],"agents":agents,"replica_groups":groups,"ca_sha256_pin":z32,"active_join_tokens":0,"issued_certs_count":3,"audit_head_seq":1,"audit_head_hash":z32,"captured_at_ms":1700000000000u64})),
                    "/v1/ctrl/tables/create" => { let mut p: CreateTableRequest = js(&req.body); let mut g = ts.lock().unwrap(); let tid = TableId(g.next_id); g.next_id += 1; p.schema.id = tid; g.by_name.insert(p.schema.name.clone(), p.schema.clone()); g.by_id.insert(tid.0, p.schema.clone()); ok(&json!({"schema": p.schema, "directory": mk_dir(tid)})) }
                    "/v1/ctrl/tables/describe" => { let p: DescribeTableRequest = js(&req.body); let g = ts.lock().unwrap(); p.table_id.and_then(|id| g.by_id.get(&id.0).cloned()).or_else(|| p.table_name.as_deref().and_then(|n| g.by_name.get(n).cloned())).map_or_else(nf, |s| ok(&json!({"directory": mk_dir(s.id), "schema": s}))) }
                    "/v1/ctrl/tables/list" => ok(&ListTablesReply { tables: ts.lock().unwrap().by_name.values().cloned().collect(), last_evaluated_table_name: None }),
                    "/v1/ctrl/tables/delete" => { let p: DeleteTableRequest = js(&req.body); let mut g = ts.lock().unwrap(); match p.table_name.as_deref().and_then(|n| g.by_name.remove(n)).or_else(|| p.table_id.and_then(|id| g.by_id.remove(&id.0))) { Some(s) => { g.by_id.remove(&s.id.0); g.by_name.remove(&s.name); g.items.remove(&s.id.0); ok(&json!({"deleted": true, "table_id": s.id, "table_name": s.name})) } None => nf() } }
                    "/v1/ctrl/tables/directory" => ok(&mk_dir(js::<TableDirectoryRequest>(&req.body).table_id.unwrap_or(TableId(1)))),
                    "/v1/ctrl/hooks/list" => ok(&*hooks.lock().unwrap()),
                    "/v1/ctrl/hooks/upsert" => { let up: HookUpsertRequest = js(&req.body); let cfg = HookConfig { id: up.id, name: up.name, preset: up.preset, url: up.url, secret_masked: up.secret.as_ref().map(|_| "****".into()), enabled: up.enabled, dedup_window_secs: up.dedup_window_secs, filter: up.filter }; let mut g = hooks.lock().unwrap(); if let Some(i) = g.iter().position(|h| h.id == cfg.id) { g[i] = cfg.clone(); } else { g.push(cfg.clone()); } ok(&cfg) }
                    "/v1/ctrl/hooks/delete" => { let id = js::<Value>(&req.body)["hook_id"].as_str().unwrap_or("").to_owned(); hooks.lock().unwrap().retain(|h| h.id != id); Chr::json(200, br#"{"deleted":true}"#.to_vec()) }
                    "/v1/ctrl/hooks/dlq/list" => ok(&*dlq.lock().unwrap()),
                    "/v1/ctrl/hooks/dlq/replay" => { let id = js::<Value>(&req.body)["entry_id"].as_str().unwrap_or("").to_owned(); let mut g = dlq.lock().unwrap(); g.iter().position(|e| e.entry_id == id).map_or_else(nf, |i| { let e = g.remove(i); ok(&json!({"delivery_id":format!("deliv-{}", e.entry_id),"hook_id":e.hook_id,"event_id":e.event.id,"event_type":e.event.event_type,"status":"delivered","attempt":e.attempts+1,"http_status":200,"error":null,"updated_at_ms":1700000005000u64})) }) }
                    "/v1/ctrl/ops/quotas/list" => Chr::json(200, br#"[{"tenant_id":"bucket-a","soft_bytes":1000000,"hard_bytes":2000000,"max_iops":1000,"max_bandwidth_bps":10000000,"warn_at_pct":80}]"#.to_vec()),
                    "/v1/ctrl/ops/ilm/list" => Chr::json(200, br#"[{"policy_id":"ilm-a","dataset":"bucket-a","rules":[{"id":"expire-logs","prefix":"logs/","action":{"action":"expire","after_days":30},"enabled":true}],"updated_at_ms":1700000000000}]"#.to_vec()),
                    "/v1/ctrl/ops/auth/get" => ok(&*auth_cfg.lock().unwrap()),
                    "/v1/ctrl/ops/auth/upsert" => { let up: contracts::ops::ExternalAuthUpsertReq = js(&req.body); let oidc = contracts::ops::OidcExternalAuthConfig { enabled: up.oidc.enabled, preset: up.oidc.preset, issuer_url: up.oidc.issuer_url.clone(), client_id: up.oidc.client_id.clone(), client_secret_masked: up.oidc.client_secret.as_ref().map(|_| "****".into()), admin_claim: up.oidc.admin_claim.clone(), admin_value: up.oidc.admin_value.clone() }; let cfg = contracts::ops::ExternalAuthConfig { oidc, workload_oidc_issuers: up.workload_oidc_issuers.iter().map(contracts::ops::WorkloadOidcIssuerConfig::normalized).collect(), updated_at_ms: 1_700_000_000_000, ..Default::default() }; *auth_cfg.lock().unwrap() = cfg.clone(); ok(&cfg) }
                    "/v1/ctrl/ops/shield/status" => ok(&*shield.lock().unwrap()),
                    "/v1/ctrl/ops/shield/policy" => { let pol: contracts::security_shield::ShieldPolicy = js(&req.body); shield.lock().unwrap().policy = pol.clone(); ok(&pol) }
                    "/v1/ctrl/ops/shield/worm/seal" => { let s: transport::SealWormRequest = js(&req.body); let now = 1_700_000_100_000u64; let lock = contracts::security_shield::WormLockRecord { lock_id: s.lock_id.unwrap_or_else(|| format!("worm-{}", s.base_generation)), scope: s.scope, snapshot_id: s.snapshot_id, branch_id: s.branch_id, base_generation: s.base_generation, retain_until_ms: s.retain_until_ms.unwrap_or(now + s.retain_secs * 1000), sealed_at_ms: s.sealed_at_ms.unwrap_or(now), reason: s.reason, principal_id: s.principal_id, sealed_by: s.sealed_by.unwrap_or_else(|| "console".into()) }; shield.lock().unwrap().active_worm_locks.push(lock.clone()); ok(&lock) }
                    "/v1/ctrl/ops/shield/worm/restore" => { let r: transport::RestoreWormRequest = js(&req.body); shield.lock().unwrap().active_worm_locks.iter().find(|l| l.lock_id == r.lock_id).cloned().map_or_else(nf, |lock| ok(&json!({"restored":true,"target_scope":r.target_scope.unwrap_or_else(|| lock.scope.clone()),"target_generation":r.target_generation.unwrap_or(lock.base_generation),"lock":lock,"restored_at_ms":1700000200000u64}))) }
                    "/v1/ctrl/ops/shield/quarantine" => { let q: transport::QuarantineRequest = js(&req.body); let rec = contracts::security_shield::QuarantinedPrincipal { principal_id: q.principal_id, reason: q.reason, incident_id: q.incident_id.unwrap_or_else(|| "inc-1".into()), worm_lock_id: q.worm_lock_id, quarantined_at_ms: 1_700_000_150_000, quarantined_by: q.quarantined_by.unwrap_or_else(|| "console".into()) }; let mut g = shield.lock().unwrap(); g.quarantined_principals.retain(|p| p.principal_id != rec.principal_id); g.quarantined_principals.push(rec.clone()); ok(&rec) }
                    "/v1/ctrl/ops/shield/unquarantine" => { let u: transport::UnquarantineRequest = js(&req.body); let mut g = shield.lock().unwrap(); g.quarantined_principals.iter().position(|p| p.principal_id == u.principal_id).map_or_else(nf, |i| ok(&json!({"unquarantined": true, "principal": g.quarantined_principals.remove(i)}))) }
                    _ => nf(),
                }
            })
        });
        let ctrl_srv = start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default().with_controller_api(ctrl_handler),
            &cc,
            &ck,
            &ca_pem,
        )?;
        let boot = BootstrapSettings {
            controller_seeds: vec![format!("https://{}", ctrl_srv.address())],
            pki_dir: Some(pki_dir),
            node_id: Some("console-tls".into()),
            ..Default::default()
        };
        let (node, origin) =
            start_console(dir.path(), pw, Some(rbac), None, with_ep, None, boot).await;
        Ok(Self {
            _dir: dir,
            node,
            agent_srv,
            ctrl_srv,
            origin,
            objects,
            web_state,
            files,
            dlq,
        })
    }
    pub async fn shutdown(self) -> Result<()> {
        self.node.shutdown().await?;
        self.agent_srv.shutdown()?;
        self.ctrl_srv.shutdown()
    }
}
