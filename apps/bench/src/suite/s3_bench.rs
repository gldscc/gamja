//! `crates/s3` in-process `PutObject` and `GetObject` throughput & P99 benchmarks.

use super::{BenchMetric, summarize_metric};
use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{Rng, nanos},
};
use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    shard::{ReadBody, ReadReply},
};
use futures_util::StreamExt;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt,
};
use parking_lot::RwLock;
use s3s::{
    S3, S3Request,
    auth::Credentials,
    dto::{GetObjectInput, PutObjectInput, StreamingBlob},
};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

const BUCKET: &str = "bench-bucket";
const DATASET: DatasetId = DatasetId(7);
const ACCESS_KEY: &str = "AKBENCH0001";
const SECRET_KEY: &str = "SKBENCH0001SECRET";
const SMALL_BYTES: usize = 4 * 1024;
const MEDIUM_BYTES: usize = 64 * 1024;
const CONCURRENT_TASKS: usize = 8;

#[derive(Clone)]
struct StoredObj {
    info: ObjectInfo,
    data: Bytes,
}

struct MemReadBody(Bytes);

impl ReadBody for MemReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::InvalidArgument("offset".into()))?;
        let len = usize::try_from(length).map_err(|_| Error::InvalidArgument("length".into()))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.0.len())
            .ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(&self.0[start..end])?;
        Ok(())
    }
}

#[derive(Default)]
struct BenchMemObjects {
    map: RwLock<HashMap<(DatasetId, String), StoredObj>>,
    next_op: AtomicU64,
}

impl BenchMemObjects {
    fn store_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        data: Bytes,
        metadata: &[u8],
    ) -> model::Result<ObjectInfo> {
        let op = self.next_op.fetch_add(1, Ordering::Relaxed) + 1;
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: OperationId(op as u128),
            logical_bytes: data.len() as u64,
            content_hash: ChunkId::from_bytes(&data),
        };
        let committed = CommittedObject {
            dataset_id: dataset,
            key: key.to_owned(),
            generation: op,
            receipt,
        };
        let info = ObjectInfo::from_blob(committed, metadata.to_vec())?;
        self.map.write().insert(
            (dataset, key.to_owned()),
            StoredObj {
                info: info.clone(),
                data,
            },
        );
        Ok(info)
    }
}

impl ObjectService for BenchMemObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<model::Result<ReadReply>> {
        let guard = self.map.read();
        let entry = match guard.get(&(dataset, key.to_owned())) {
            Some(e) => e.clone(),
            None => return Some(Err(Error::NotFound)),
        };
        Some(Ok(ReadReply {
            object: entry.info,
            body: Box::new(MemReadBody(entry.data)),
        }))
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> model::Result<ObjectInfo> {
        self.map
            .read()
            .get(&(dataset, key.to_owned()))
            .map(|e| e.info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<ObjectInfo> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.store_bytes(dataset, key, Bytes::from(buf), metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<ObjectInfo> {
        self.store_bytes(dataset, key, Bytes::copy_from_slice(input), metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> model::Result<()> {
        let guard = self.map.read();
        let entry = guard
            .get(&(object.dataset_id, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| Error::InvalidArgument("offset".into()))?;
        let len = usize::try_from(length).map_err(|_| Error::InvalidArgument("length".into()))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= entry.data.len())
            .ok_or(Error::InvalidArgument("range".into()))?;
        output.write_all(&entry.data[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _condition: ObjectCondition,
    ) -> model::Result<()> {
        self.map.write().remove(&(dataset, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        _after: Option<&str>,
        limit: usize,
    ) -> model::Result<ObjectPage> {
        let guard = self.map.read();
        let objects: Vec<ObjectInfo> = guard
            .iter()
            .filter(|((ds, k), _)| *ds == dataset && k.starts_with(prefix))
            .take(limit)
            .map(|(_, v)| v.info.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }

    fn rename_object(
        &self,
        dataset: DatasetId,
        source: &str,
        destination: &str,
    ) -> model::Result<()> {
        let mut guard = self.map.write();
        let mut entry = guard
            .remove(&(dataset, source.to_owned()))
            .ok_or(Error::NotFound)?;
        entry.info.key = destination.to_owned();
        guard.insert((dataset, destination.to_owned()), entry);
        Ok(())
    }
}

#[derive(Default)]
struct BenchMemState(RwLock<BTreeMap<String, Vec<u8>>>);

impl StateStore for BenchMemState {
    fn load(&self, key: &str) -> model::Result<Option<StateValue>> {
        Ok(self.0.read().get(key).cloned().map(Bytes::from))
    }
    fn save(&self, key: &str, value: &[u8]) -> model::Result<()> {
        self.0.write().insert(key.to_owned(), value.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> model::Result<()> {
        self.0.write().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> model::Result<StatePage> {
        let g = self.0.read();
        let mut keys: Vec<String> = g
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = keys.len() > limit;
        keys.truncate(limit);
        let next_cursor = has_more.then(|| keys.last().cloned()).flatten();
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> model::Result<()> {
        let mut g = self.0.write();
        for change in changes {
            match &change.condition {
                StateCondition::Any => {}
                StateCondition::Missing if g.contains_key(&change.key) => {
                    return Err(Error::Conflict("key exists".into()));
                }
                StateCondition::Missing => {}
                StateCondition::Revision(rev)
                    if g.get(&change.key).map(|v| ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("revision mismatch".into()));
                }
                StateCondition::Revision(_) => {}
            }
            match &change.value {
                Some(val) => {
                    g.insert(change.key.clone(), val.to_vec());
                }
                None => {
                    g.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

fn fill_payload(seed: u64, len: usize) -> Bytes {
    let mut rng = Rng::new(seed);
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        let b = rng.next_u64().to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }
    Bytes::from(buf)
}

fn make_request<T>(input: T, method: http::Method, path: &str) -> S3Request<T> {
    let uri = path
        .parse::<http::Uri>()
        .unwrap_or_else(|_| http::Uri::from_static("/"));
    S3Request {
        input,
        method,
        uri,
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(Credentials {
            access_key: ACCESS_KEY.into(),
            secret_key: SECRET_KEY.into(),
        }),
        region: None,
        service: Some("s3".into()),
        trailing_headers: None,
    }
}

async fn drain_get(gateway: &s3::Gateway, key: &str, expected_len: usize) -> bool {
    let input = GetObjectInput::builder()
        .bucket(BUCKET.to_owned())
        .key(key.to_owned())
        .build()
        .ok();
    let Some(input) = input else {
        return false;
    };
    let mut req = make_request(input, http::Method::GET, &format!("/{BUCKET}/{key}"));
    if s3::authenticate_in_process(gateway, &mut req, BUCKET, "s3:GetObject")
        .await
        .is_err()
    {
        return false;
    }
    let Ok(resp) = gateway.get_object(req).await else {
        return false;
    };
    let Some(mut body) = resp.output.body else {
        return expected_len == 0;
    };
    let mut total = 0usize;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(bytes) => total += bytes.len(),
            Err(_) => return false,
        }
    }
    total == expected_len
}

async fn do_put(gateway: &s3::Gateway, key: &str, payload: Bytes) -> bool {
    let len = payload.len() as i64;
    let input = PutObjectInput::builder()
        .bucket(BUCKET.to_owned())
        .key(key.to_owned())
        .content_length(Some(len))
        .body(Some(StreamingBlob::from(payload)))
        .build()
        .ok();
    let Some(input) = input else {
        return false;
    };
    let mut req = make_request(input, http::Method::PUT, &format!("/{BUCKET}/{key}"));
    if s3::authenticate_in_process(gateway, &mut req, BUCKET, "s3:PutObject")
        .await
        .is_err()
    {
        return false;
    }
    gateway.put_object(req).await.is_ok()
}

struct BenchAllowAllProvider;

impl s3::CredentialProvider for BenchAllowAllProvider {
    fn lookup<'life0, 'life1, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = model::Result<Option<s3::SigningCredential>>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let matched = access_key == ACCESS_KEY;
        Box::pin(std::future::ready(Ok(matched.then(|| {
            s3::SigningCredential {
                secret_key: SECRET_KEY.into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{ACCESS_KEY}"),
            }
        }))))
    }

    fn authorize<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
        _: Option<&'life2 str>,
        _: &'life3 str,
        _: &'life4 str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = model::Result<bool>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        let matched = access_key == ACCESS_KEY;
        Box::pin(std::future::ready(Ok(matched)))
    }
}

struct BudgetCharge {
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for BudgetCharge {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn bounded_memory_reserve(limit_bytes: usize) -> Arc<s3::MemoryReserve> {
    let used = Arc::new(AtomicUsize::new(0));
    Arc::new(move |bytes: usize| {
        let mut cur = used.load(Ordering::Acquire);
        loop {
            let next = cur
                .checked_add(bytes)
                .filter(|&n| n <= limit_bytes)
                .ok_or_else(|| Error::ResourceExhausted("bench memory budget exhausted".into()))?;
            match used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Box::new(BudgetCharge {
                        used: Arc::clone(&used),
                        bytes,
                    }) as Box<dyn Send>);
                }
                Err(actual) => cur = actual,
            }
        }
    })
}

pub(super) fn run(args: &Args) -> Result<Vec<BenchMetric>> {
    let dir = args.directory.join("s3");
    fs::create_dir(&dir)?;

    let objects = Arc::new(BenchMemObjects::default());
    let parts = Arc::new(BenchMemObjects::default());
    let records = Arc::new(BenchMemState::default());

    let mut cfg = s3::Config::new(dir.join("spool"), s3::PersistentState { records, parts });
    cfg.security.buckets.insert(BUCKET.into(), DATASET);
    cfg.security.credential_provider = Some(Arc::new(BenchAllowAllProvider));
    cfg.limits.storage_workers = 16;
    cfg.limits.read_workers = 16;
    cfg.limits.max_active_requests = 64;
    cfg.admission.memory_reserve = Some(bounded_memory_reserve(64 * 1024 * 1024));
    let gateway = s3::Gateway::new(objects, cfg)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let iters = args.settings.iterations.clamp(128, 1024);
    let payload_4k = fill_payload(args.settings.seed ^ 0x5333_0004, SMALL_BYTES);
    let payload_64k = fill_payload(args.settings.seed ^ 0x5333_0064, MEDIUM_BYTES);

    runtime.block_on(async {
        // Warmup
        for i in 0..8 {
            let k = format!("warm/{i}");
            let _ = do_put(&gateway, &k, payload_4k.clone()).await;
            let _ = drain_get(&gateway, &k, SMALL_BYTES).await;
        }

        // 1) In-process PutObject 4 KiB
        let mut put4k = Series::new(iters);
        let wall = Instant::now();
        for i in 0..iters {
            let key = format!("obj4k/{i:06}");
            let t0 = Instant::now();
            let ok = do_put(&gateway, &key, payload_4k.clone()).await;
            put4k.push(nanos(t0), if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
        let put4k_elapsed = nanos(wall);

        // 2) In-process GetObject 4 KiB (serial)
        let mut get4k = Series::new(iters);
        let wall = Instant::now();
        for i in 0..iters {
            let key = format!("obj4k/{:06}", i % iters);
            let t0 = Instant::now();
            let ok = drain_get(&gateway, &key, SMALL_BYTES).await;
            get4k.push(nanos(t0), if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
        let get4k_elapsed = nanos(wall);

        // 3) In-process GetObject 4 KiB (8 concurrent async tasks)
        let per_task = (iters / 2).clamp(32, 256);
        let wall = Instant::now();
        let mut tasks = Vec::with_capacity(CONCURRENT_TASKS);
        for tid in 0..CONCURRENT_TASKS {
            let gw = gateway.clone();
            tasks.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_task);
                for op in 0..per_task {
                    let key = format!("obj4k/{:06}", (tid * per_task + op) % iters);
                    let t0 = Instant::now();
                    let ok = drain_get(&gw, &key, SMALL_BYTES).await;
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        let mut get4k_conc = Series::new(CONCURRENT_TASKS * per_task);
        for handle in tasks {
            let local = handle.await.unwrap_or_default();
            for (dt, ok) in local {
                get4k_conc.push(dt, if ok { SMALL_BYTES as u64 } else { 0 }, ok);
            }
        }
        let get4k_conc_elapsed = nanos(wall);

        // 4) In-process PutObject 64 KiB
        let med_iters = (iters / 2).clamp(64, 512);
        let mut put64k = Series::new(med_iters);
        let wall = Instant::now();
        for i in 0..med_iters {
            let key = format!("obj64k/{i:06}");
            let t0 = Instant::now();
            let ok = do_put(&gateway, &key, payload_64k.clone()).await;
            put64k.push(nanos(t0), if ok { MEDIUM_BYTES as u64 } else { 0 }, ok);
        }
        let put64k_elapsed = nanos(wall);

        // 5) In-process GetObject 64 KiB
        let mut get64k = Series::new(med_iters);
        let wall = Instant::now();
        for i in 0..med_iters {
            let key = format!("obj64k/{:06}", i % med_iters);
            let t0 = Instant::now();
            let ok = drain_get(&gateway, &key, MEDIUM_BYTES).await;
            get64k.push(nanos(t0), if ok { MEDIUM_BYTES as u64 } else { 0 }, ok);
        }
        let get64k_elapsed = nanos(wall);

        Ok(vec![
            summarize_metric(
                "s3",
                "put_object_4k",
                put4k,
                put4k_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_4k",
                get4k,
                get4k_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_4k_8c",
                get4k_conc,
                get4k_conc_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "put_object_64k",
                put64k,
                put64k_elapsed,
                1,
                Some(MEDIUM_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_64k",
                get64k,
                get64k_elapsed,
                1,
                Some(MEDIUM_BYTES as u64),
            ),
        ])
    })
}
