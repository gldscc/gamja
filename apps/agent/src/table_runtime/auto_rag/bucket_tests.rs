//! Deterministic regression tests for Phase C4 Bucket Auto-Index Toggle, Backfill,
//! Generation Reindex with atomic catalog CAS swap, Reconciliation, Policy Adoption/Conflicts,
//! and Law 4 Multi-Shard (`K = 4`) + Restart + Zero-Residual verification.

use super::{
    AgentAutoRagRpc, AutoRagEmbedderFactory, AutoRagListedObject, AutoRagObjectReader,
    AutoRagRuntime, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
};
use crate::{
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use contracts::{
    agent::OnlineGcRequest,
    auto_rag::{
        AutoRagPolicy, BucketAutoIndexPhase, CreateAutoRagPolicyReq, EmbedEndpointConfig,
        PutBucketAutoIndexReq, is_auto_index_id_conflict, is_auto_index_table_conflict,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    events::{CloudEvent, EventSeverity},
    replication::ReplicaGroupId,
    slab::SlabPort,
    table::{
        AttributeType, AttributeValue, EmbeddedTableIdCatalog, KeyAttribute, KeyCondition,
        KeySchema, PartitionId, QueryReq, TableId, TableName, TablePort, TableSchema, TableSpec,
        VectorQueryReq, VectorSearchPort,
    },
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use placement::MediaClass;
use pool::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter,
    gc::{OnlineGcConfig, OnlineGcEngine},
};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::{
    auto_rag::{ChunkEmbedder, default_rag_table_schema, object_partition_key},
    keys,
};
use transport::AutoRagRpcHandler;
use volume::Limits;

type ObjectMap = BTreeMap<(String, String), (String, Vec<u8>)>;

#[allow(clippy::disallowed_methods)]
fn test_sleep(d: Duration) {
    std::thread::sleep(d);
}

struct InMemBucketReader {
    objects: RwLock<ObjectMap>,
}

impl InMemBucketReader {
    fn new() -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
        }
    }

    fn put(&self, bucket: &str, key: &str, etag: &str, body: Vec<u8>) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), (etag.to_owned(), body));
    }

    fn remove(&self, bucket: &str, key: &str) {
        self.objects
            .write()
            .remove(&(bucket.to_owned(), key.to_owned()));
    }
}

impl AutoRagObjectReader for InMemBucketReader {
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let guard = self.objects.read();
        let (_, body) = guard
            .get(&(bucket.to_owned(), key.to_owned()))
            .ok_or(Error::NotFound)?;
        if body.len() as u64 > max_bytes {
            return Err(Error::InvalidArgument("object exceeds max_bytes".into()));
        }
        Ok(body.clone())
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        start_after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        let guard = self.objects.read();
        let start = match start_after {
            Some(after) if after >= prefix => {
                std::ops::Bound::Excluded((bucket.to_owned(), after.to_owned()))
            }
            _ => std::ops::Bound::Included((bucket.to_owned(), prefix.to_owned())),
        };
        let mut iter = guard
            .range((start, std::ops::Bound::Unbounded))
            .take_while(|((b, k), _)| b == bucket && k.starts_with(prefix));
        let mut out = Vec::with_capacity(limit.min(256));
        for ((_, k), (etag, body)) in iter.by_ref().take(limit) {
            out.push(AutoRagListedObject {
                key: k.clone(),
                etag: etag.clone(),
                size: body.len() as u64,
                content_type: Some("text/plain".into()),
            });
        }
        let next = if iter.next().is_some() {
            out.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok((out, next))
    }
}

struct CountingDimEmbedder {
    dims: usize,
    calls: Arc<AtomicUsize>,
}

impl ChunkEmbedder for CountingDimEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        self.calls.fetch_add(texts.len(), Ordering::Relaxed);
        Ok(texts
            .iter()
            .map(|t| {
                let mut v = vec![0.0f32; self.dims];
                if !v.is_empty() {
                    let h = blake3::hash(t.as_bytes());
                    let b = h.as_bytes();
                    v[0] = 0.8;
                    for (idx, slot) in v.iter_mut().enumerate().skip(1) {
                        *slot = (f32::from(b[idx % b.len()]) / 255.0) - 0.5;
                    }
                    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                    if norm > 0.0 {
                        for slot in &mut v {
                            *slot /= norm;
                        }
                    }
                }
                v
            })
            .collect())
    }
}

fn counting_embedder_factory(calls: Arc<AtomicUsize>) -> AutoRagEmbedderFactory {
    Arc::new(move |policy: &AutoRagPolicy| {
        let dims = policy.dense_embed.as_ref().map_or(0, |d| d.dimensions);
        Ok(Arc::new(CountingDimEmbedder {
            dims,
            calls: Arc::clone(&calls),
        }))
    })
}

struct SingleNodeFixture {
    owner: Arc<pool::approval::Owner>,
    gc: OnlineGcEngine,
    tr: Arc<TableRuntime>,
}

impl SingleNodeFixture {
    fn create(img: &Path, capacity: u64) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        drop(pool::Pool::create_image(img, capacity, limits.clone())?);
        Self::open(img)
    }

    fn open(img: &Path) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img.to_path_buf()],
            limits,
        )?);
        let gc = OnlineGcEngine::for_runtime(owner.runtime().clone(), OnlineGcConfig::default())?;
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([7; 16]),
            ..TableRuntimeConfig::default()
        };
        let tr = TableRuntime::open(owner.raw_store(), owner.runtime().clone(), cfg)?;
        Ok(Self { owner, gc, tr })
    }

    fn run_gc(&self) -> Result<()> {
        let batch = self.owner.runtime().checkpoint_batch_limit().max(64);
        while self.owner.runtime().checkpoint(batch)? > 0 {}
        let _ = self.gc.run_once(OnlineGcRequest::default())?;
        Ok(())
    }
}

fn count_store_prefix(store: &volume::Store, prefix: &[u8]) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut n = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(prefix, cursor.as_deref(), 128)?;
        n += page.entries.len();
        match &page.next_cursor {
            Some(next) => cursor = Some(next.clone()),
            None => break,
        }
    }
    Ok(n)
}

fn query_doc_chunks(
    port: &dyn TablePort,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<usize> {
    let pk = object_partition_key(bucket, key);
    let resp = port.query(&QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 100,
        exclusive_start_key: None,
    })?;
    Ok(resp.items.len())
}

fn dense_cfg(model: &str, dimensions: usize) -> EmbedEndpointConfig {
    EmbedEndpointConfig {
        endpoint_url: "https://embed.example/v1".into(),
        model: model.into(),
        api_key: None,
        dimensions,
        allow_local_loopback: false,
    }
}

fn put_req(bucket: &str, enabled: bool) -> PutBucketAutoIndexReq {
    PutBucketAutoIndexReq {
        bucket: bucket.into(),
        enabled,
        target_table: None,
        provider_id: None,
        dense_embed: None,
        sparse_bm25: Some(true),
        include_prefixes: None,
        include_suffixes: None,
        max_object_bytes: None,
    }
}

fn plain_table_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = TableSpec {
        name: name.into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: Default::default(),
        created_at_ms: 1,
        incarnation: 1,
        ownership: Default::default(),
    }
    .into_schema(id);
    s.incarnation = 1;
    s
}

#[test]
fn ac1_backfill_10k_objects_and_crash_restart_resume_zero_reembeds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac1.img");
    let reader = Arc::new(InMemBucketReader::new());
    const TOTAL: usize = 10_000;
    for i in 0..TOTAL {
        let key = format!("doc-{i:05}.txt");
        let etag = format!("etag-{i:05}");
        let body = format!("gamja document number {i} content alpha beta").into_bytes();
        reader.put("docs", &key, &etag, body);
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let mut req = put_req("docs", true);
    req.provider_id = Some("local-4d".into());
    req.dense_embed = Some(dense_cfg("m-4d", 4));
    req.sparse_bm25 = Some(false);

    // Phase 1: create store, enable toggle, backfill partway (4,000 objects), then simulate crash/restart.
    let target_table_name;
    {
        // 16 GiB sparse image gives a 2 GiB B+Tree window (capacity/8 = 32 segments) while using
        // minimal actual disk blocks; test fixture has no background GC loop, so we run explicit
        // checkpoint + segment GC between bounded backfill steps.
        let fx = SingleNodeFixture::create(&img, 16 << 30)?;
        let rt = AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
        rt.attach_object_reader(reader.clone());
        rt.attach_embedder_factory(counting_embedder_factory(Arc::clone(&embed_calls)));
        rt.set_backfill_concurrency(4);
        rt.set_reconcile_interval_ms(0);

        let st = rt.put_bucket_auto_index(&req)?;
        assert_eq!(st.state, BucketAutoIndexPhase::Backfilling);
        target_table_name = st.target_table.clone();

        // Advance 4,000 objects (8 pages x 500 = 4,000), running checkpoint + GC periodically.
        for step in 0..8 {
            rt.step_bucket_jobs(500)?;
            if step % 2 == 1 {
                fx.run_gc()?;
            }
        }
        let mid = rt.get_bucket_auto_index("docs")?;
        assert_eq!(
            mid.failed,
            0,
            "unexpected backfill failures: first dlq={:?}",
            rt.list_dlq(Some("bucket.docs"))?.first()
        );
        assert_eq!(mid.state, BucketAutoIndexPhase::Backfilling);
        assert_eq!(mid.indexed, 4_000);
        assert_eq!(embed_calls.load(Ordering::Relaxed), 4_000);
        // Drop runtime + fixture (simulated crash/restart).
    }

    // Phase 2: reopen from disk and resume to 10,000 with ZERO re-embeds of the first 4,000 docs!
    let fx = SingleNodeFixture::open(&img)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.attach_object_reader(reader.clone());
    rt.attach_embedder_factory(counting_embedder_factory(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_reconcile_interval_ms(0);

    let mut post_steps = 0usize;
    while rt.step_bucket_jobs(500)? > 0 {
        post_steps += 1;
        if post_steps.is_multiple_of(2) {
            fx.run_gc()?;
        }
    }
    let done = rt.get_bucket_auto_index("docs")?;
    assert_eq!(done.state, BucketAutoIndexPhase::Ready);
    assert_eq!(done.indexed, TOTAL as u64);
    assert_eq!(done.failed, 0);
    assert_eq!(done.pending, 0);

    // Exact zero re-embeds: 10,000 total single-chunk objects -> exactly 10,000 embed calls!
    assert_eq!(embed_calls.load(Ordering::Relaxed), TOTAL);

    // Spot-check first, mid (around restart boundary), and last documents exist in the RAG table.
    let tid = engine
        .get_table_schema_by_name(&TableName::parse(&target_table_name)?)?
        .id;
    for k in [
        "doc-00000.txt",
        "doc-03999.txt",
        "doc-04000.txt",
        "doc-09999.txt",
    ] {
        assert_eq!(query_doc_chunks(&engine, tid, "docs", k)?, 1);
    }
    Ok(())
}

#[test]
fn ac2_extra_ac3_ac4_generation_swap_under_concurrent_queries_and_drain_drop() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac2.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let store = fx.owner.raw_store();
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..40 {
        reader.put(
            "docs",
            &format!("doc-{i:03}.txt"),
            &format!("e-{i}"),
            format!("vector search document {i} content").into_bytes(),
        );
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.attach_object_reader(reader.clone());
    rt.attach_embedder_factory(counting_embedder_factory(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_generation_drain_ms(50);
    rt.set_reconcile_interval_ms(0);

    // Gen 0 with dim=4.
    let mut r0 = put_req("docs", true);
    r0.provider_id = Some("prov-a".into());
    r0.dense_embed = Some(dense_cfg("model-4", 4));
    let st0 = rt.put_bucket_auto_index(&r0)?;
    let tname = TableName::parse(&st0.target_table)?;
    rt.drain_bucket_jobs(16)?;
    let gen0_id = engine.get_table_schema_by_name(&tname)?.id;
    assert_eq!(engine.list_tables()?.len(), 1);

    // Switch provider to dim=8 -> starts hidden generation 1.
    let mut r1 = put_req("docs", true);
    r1.provider_id = Some("prov-b".into());
    r1.dense_embed = Some(dense_cfg("model-8", 8));
    let st1 = rt.put_bucket_auto_index(&r1)?;
    assert_eq!(st1.state, BucketAutoIndexPhase::Reindexing);
    assert_eq!(st1.generation, 0);

    // Extra AC4: `list_tables()` MUST NEVER show the hidden generation 1 table.
    let listed_mid = engine.list_tables()?;
    assert_eq!(listed_mid.len(), 1);
    assert_eq!(listed_mid[0].id, gen0_id);

    // Extra AC3 + AC2: spawn concurrent query thread running throughout gen 1 backfill & atomic swap.
    let stop_reader = Arc::new(AtomicBool::new(false));
    let saw_gen0 = Arc::new(AtomicUsize::new(0));
    let saw_gen1 = Arc::new(AtomicUsize::new(0));
    let failed_or_empty = Arc::new(AtomicUsize::new(0));

    let q_engine = engine.clone();
    let q_name = tname.clone();
    let q_stop = Arc::clone(&stop_reader);
    let q_g0 = Arc::clone(&saw_gen0);
    let q_g1 = Arc::clone(&saw_gen1);
    let q_fail = Arc::clone(&failed_or_empty);
    let reader_handle = std::thread::spawn(move || {
        while !q_stop.load(Ordering::Acquire) {
            // Resolve `name -> TableId` once and query against that TableId's vector dimensions.
            let Ok(schema) = q_engine.get_table_schema_by_name(&q_name) else {
                q_fail.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let dims = schema.vector_indexes[0].dimension as usize;
            let mut qvec = vec![0.0f32; dims];
            qvec[0] = 1.0;
            let res = q_engine.vector_query(&VectorQueryReq {
                table_id: schema.id,
                index_name: schema.vector_indexes[0].name.clone(),
                partition_key: None,
                vector: qvec,
                top_k: 5,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: true,
                include_vector: false,
                include_item: true,
            });
            match res {
                Ok(resp) if !resp.hits.is_empty() => {
                    if dims == 4 {
                        q_g0.fetch_add(1, Ordering::Relaxed);
                    } else if dims == 8 {
                        q_g1.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {
                    q_fail.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // Step gen 1 backfill across multiple ticks through the atomic CAS swap.
    for _ in 0..8 {
        rt.step_bucket_jobs(8)?;
        test_sleep(Duration::from_millis(2));
    }
    rt.drain_bucket_jobs(16)?;
    // Let reader observe post-swap gen 1 queries before stopping.
    test_sleep(Duration::from_millis(15));
    stop_reader.store(true, Ordering::Release);
    reader_handle.join().expect("reader thread");

    assert_eq!(
        failed_or_empty.load(Ordering::Relaxed),
        0,
        "zero failed or empty-result queries allowed across generation swap"
    );
    assert!(
        saw_gen0.load(Ordering::Relaxed) > 0,
        "must have served gen 0 before swap"
    );
    assert!(
        saw_gen1.load(Ordering::Relaxed) > 0,
        "must have served gen 1 after swap"
    );

    let post_swap = rt.get_bucket_auto_index("docs")?;
    assert_eq!(post_swap.state, BucketAutoIndexPhase::Ready);
    assert_eq!(post_swap.generation, 1);
    let gen1_id = engine.get_table_schema_by_name(&tname)?.id;
    assert_ne!(gen0_id, gen1_id);
    assert_eq!(engine.list_tables()?.len(), 1);

    // Wait past drain window (50ms) and step to retire + drop old gen 0 table and its manifests.
    test_sleep(Duration::from_millis(70));
    rt.step_bucket_jobs(16)?;

    // Old gen0_id is dropped -> direct access returns retryable `Error::NotFound`, while re-resolving
    // by name immediately yields `gen1_id` and succeeds!
    assert!(matches!(
        engine.get_table_schema(gen0_id),
        Err(Error::NotFound)
    ));
    assert_eq!(
        count_store_prefix(&store, &keys::table_prefix(gen0_id)?)?,
        0
    );
    assert_eq!(
        count_store_prefix(&store, b"\x82rag_doc/bucket.docs/g0/")?,
        0
    );
    assert_eq!(
        count_store_prefix(&store, b"\x82rag_doc/bucket.docs/g1/")?,
        40
    );
    // Gen 1 serves queries cleanly.
    assert_eq!(
        query_doc_chunks(&engine, gen1_id, "docs", "doc-000.txt")?,
        1
    );
    Ok(())
}

#[test]
fn ac3_suppressed_event_deletes_and_reconcile() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac3.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..200 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v1-{i}"),
            format!("reconcile content {i}").into_bytes(),
        );
    }

    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.attach_object_reader(reader.clone());
    rt.set_reconcile_interval_ms(0);

    let st = rt.put_bucket_auto_index(&put_req("docs", true))?;
    let tname = TableName::parse(&st.target_table)?;
    rt.drain_bucket_jobs(64)?;
    let tid = engine.get_table_schema_by_name(&tname)?.id;

    // Suppress events: delete exactly 100 objects, add 5 new objects, and mutate 3 ETags directly.
    for i in 0..100 {
        reader.remove("docs", &format!("k-{i:03}.txt"));
    }
    for i in 200..205 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v1-{i}"),
            format!("new object {i}").into_bytes(),
        );
    }
    for i in 100..103 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v2-{i}"),
            format!("updated object {i}").into_bytes(),
        );
    }

    let report = rt.reconcile_bucket_auto_index("docs")?;
    assert_eq!(report.deleted_orphans, 100);
    assert_eq!(report.enqueued_missing_or_stale, 8);

    // Exactly those 100 deleted objects have 0 chunks; the remaining 100 + 5 new objects have 1 chunk each.
    for i in 0..100 {
        assert_eq!(
            query_doc_chunks(&engine, tid, "docs", &format!("k-{i:03}.txt"))?,
            0
        );
    }
    for i in 100..205 {
        assert_eq!(
            query_doc_chunks(&engine, tid, "docs", &format!("k-{i:03}.txt"))?,
            1
        );
    }
    Ok(())
}

#[test]
fn extra_ac1_ac2_existing_policies_conflicts_adoption_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("extra.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let store = fx.owner.raw_store();
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    reader.put("docs", "hello.txt", "e1", b"hello world text".to_vec());

    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.attach_object_reader(reader.clone());
    rt.set_reconcile_interval_ms(0);

    // Extra AC1: create TWO pre-existing caller-ID policies on bucket `docs`.
    for (idx, (pid, tbl)) in [("custom-a", "tbl_a"), ("custom-b", "tbl_b")]
        .iter()
        .enumerate()
    {
        let p = CreateAutoRagPolicyReq {
            policy_id: (*pid).into(),
            source_bucket: "docs".into(),
            prefix_filter: String::new(),
            target_table: (*tbl).into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 128,
            chunk_overlap: 16,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        }
        .into_policy(1)?;
        let tid = TableId(500 + idx as u64);
        let schema = default_rag_table_schema(tid, &p)?;
        engine.create_table(&schema)?;
        rt.upsert_policy(&p)?;
    }

    // Enable bucket toggle on `docs`.
    let st = rt.put_bucket_auto_index(&put_req("docs", true))?;
    assert_eq!(st.other_policies, vec!["custom-a", "custom-b"]);
    rt.drain_bucket_jobs(32)?;

    // Live S3 event indexes into BOTH caller-ID policies AND the toggle policy!
    let evt = CloudEvent::new(
        "evt-1",
        "s3/test",
        "io.gamja.storage.object.put",
        1_700_000_000_000,
        "docs/hello.txt",
        EventSeverity::Info,
        serde_json::json!({
            "bucket": "docs",
            "key": "hello.txt",
            "etag": "e1"
        }),
    );
    rt.enqueue_cloud_event(evt, Some(b"hello world text".to_vec()))?;
    rt.step_once(16)?;

    let tid_a = engine
        .get_table_schema_by_name(&TableName::parse("tbl_a")?)?
        .id;
    let tid_b = engine
        .get_table_schema_by_name(&TableName::parse("tbl_b")?)?
        .id;
    assert_eq!(query_doc_chunks(&engine, tid_a, "docs", "hello.txt")?, 1);
    assert_eq!(query_doc_chunks(&engine, tid_b, "docs", "hello.txt")?, 1);

    // Disable toggle -> index & table remain intact.
    let disabled = rt.put_bucket_auto_index(&put_req("docs", false))?;
    assert!(!disabled.enabled);
    assert_eq!(disabled.state, BucketAutoIndexPhase::Disabled);
    let toggle_tbl = TableName::parse(&disabled.target_table)?;
    assert!(engine.get_table_schema_by_name(&toggle_tbl).is_ok());

    // Delete toggle -> drops toggle policy, job, manifests, and toggle table, while `other_policies` stay untouched!
    rt.delete_bucket_auto_index("docs")?;
    assert!(matches!(
        engine.get_table_schema_by_name(&toggle_tbl),
        Err(Error::NotFound)
    ));
    assert_eq!(count_store_prefix(&store, b"\x82rag_idx/bucket.docs/")?, 0);
    assert_eq!(count_store_prefix(&store, b"\x82rag_doc/bucket.docs/")?, 0);
    assert_eq!(count_store_prefix(&store, b"\x82rag_job/docs")?, 0);
    assert!(rt.get_policy("custom-a")?.is_some());
    assert!(rt.get_policy("custom-b")?.is_some());
    let after_del = rt.get_bucket_auto_index("docs")?;
    assert!(!after_del.enabled);
    assert_eq!(after_del.other_policies, vec!["custom-a", "custom-b"]);

    // Extra AC2: pre-existing `bucket.conflict` bound to a DIFFERENT `source_bucket` fails closed with
    // `AutoIndexIdConflict` and writes NOTHING.
    let foreign_policy = AutoRagPolicy {
        policy_id: "bucket.conflict".into(),
        source_bucket: "other-bucket".into(),
        prefix_filter: String::new(),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        target_table: "foreign_tbl".into(),
        provider_id: None,
        vector_index_name: None,
        sparse_index_name: Some("bm25_idx".into()),
        chunk_tokens: 128,
        chunk_overlap: 16,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 1024 * 1024,
        enabled: true,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    rt.upsert_policy(&foreign_policy)?;
    let err = rt
        .put_bucket_auto_index(&put_req("conflict", true))
        .expect_err("must fail with AutoIndexIdConflict");
    assert!(is_auto_index_id_conflict(&err));
    // Verify NOTHING was written or mutated.
    assert_eq!(
        rt.get_policy("bucket.conflict")?.unwrap().source_bucket,
        "other-bucket"
    );
    assert_eq!(count_store_prefix(&store, b"\x82rag_job/conflict")?, 0);

    // Adoption: pre-existing `bucket.adopt` with `source_bucket == "adopt"` is adopted cleanly.
    let adopt_policy = AutoRagPolicy {
        policy_id: "bucket.adopt".into(),
        source_bucket: "adopt".into(),
        target_table: "adopt_rag".into(),
        ..foreign_policy.clone()
    };
    let adopt_tid = TableId(600);
    engine.create_table(&default_rag_table_schema(adopt_tid, &adopt_policy)?)?;
    rt.upsert_policy(&adopt_policy)?;
    let adopted = rt.put_bucket_auto_index(&put_req("adopt", true))?;
    assert!(adopted.enabled);
    assert_eq!(adopted.policy_id, "bucket.adopt");
    assert_eq!(adopted.target_table, "adopt_rag");

    // Unrelated pre-existing target table fails closed with `AutoIndexTableConflict`.
    let unrelated_schema = plain_table_schema(TableId(700), "taken_table");
    engine.create_table(&unrelated_schema)?;
    let mut bad_tbl = put_req("fresh-bkt", true);
    bad_tbl.target_table = Some("taken_table".into());
    let tbl_err = rt
        .put_bucket_auto_index(&bad_tbl)
        .expect_err("must fail with AutoIndexTableConflict");
    assert!(is_auto_index_table_conflict(&tbl_err));
    assert!(rt.get_policy("bucket.fresh-bkt")?.is_none());
    Ok(())
}

#[test]
fn law4_multi_shard_k4_rpc_generation_swap_and_free_form_rejection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        dir.path().join("slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
    let disks = (0..4)
        .map(|idx| DiskSpec {
            disk_id: format!("disk-{idx}"),
            control_path: dir.path().join(format!("disk-{idx}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        16 << 20,
        Some(fabric),
    )?);
    let guard = router.shards();
    let specs: Vec<_> = guard.iter().map(|s| (s.owner.as_ref(), 1usize)).collect();
    let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
    drop(guard);

    let table_router = Arc::new(
        MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig::default(),
            slab,
            None,
        )
        .with_table_id_authority(Arc::new(EmbeddedTableIdCatalog)),
    );
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..12 {
        reader.put(
            "k4docs",
            &format!("f-{i:02}.txt"),
            &format!("et-{i}"),
            format!("multi shard doc {i}").into_bytes(),
        );
    }

    let rpc = AgentAutoRagRpc::new(Arc::clone(&table_router));

    // Free-form create RPC MUST reject `bucket.` policy ID prefix.
    let bad_policy = AutoRagPolicy {
        policy_id: "bucket.sneaky".into(),
        source_bucket: "k4docs".into(),
        prefix_filter: String::new(),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        target_table: "sneaky_tbl".into(),
        provider_id: None,
        vector_index_name: None,
        sparse_index_name: Some("bm25_idx".into()),
        chunk_tokens: 128,
        chunk_overlap: 16,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 1024 * 1024,
        enabled: true,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    assert!(matches!(
        rpc.handle(AutoRagRpcReq::UpsertPolicy(bad_policy)),
        Err(Error::InvalidArgument(_))
    ));

    // Enable via RPC on K=4 router, backfill, switch provider across shards, swap, and drain-drop!
    let auth_rt = table_router.metadata_authority_engine()?;
    let calls = Arc::new(AtomicUsize::new(0));
    auth_rt.auto_rag().attach_object_reader(reader);
    auth_rt
        .auto_rag()
        .attach_embedder_factory(counting_embedder_factory(calls));
    auth_rt.auto_rag().set_generation_drain_ms(20);
    auth_rt.auto_rag().set_reconcile_interval_ms(0);

    let mut r0 = put_req("k4docs", true);
    r0.provider_id = Some("p0".into());
    r0.dense_embed = Some(dense_cfg("m4", 4));
    let st = match rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(r0))? {
        AutoRagRpcResp::BucketAutoIndexStatus(s) => *s,
        other => panic!("unexpected {other:?}"),
    };
    let tname = TableName::parse(&st.target_table)?;
    auth_rt.auto_rag().drain_bucket_jobs(16)?;
    let g0_id = table_router.get_table_schema_by_name(&tname)?.id;
    assert_eq!(table_router.list_tables()?.len(), 1);

    let mut r1 = put_req("k4docs", true);
    r1.provider_id = Some("p1".into());
    r1.dense_embed = Some(dense_cfg("m8", 8));
    rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(r1))?;
    // Hidden gen 1 invisible in K=4 `list_tables()`.
    assert_eq!(table_router.list_tables()?.len(), 1);
    auth_rt.auto_rag().drain_bucket_jobs(16)?;
    let g1_id = table_router.get_table_schema_by_name(&tname)?.id;
    assert_ne!(g0_id, g1_id);
    assert_eq!(table_router.list_tables()?.len(), 1);

    test_sleep(Duration::from_millis(35));
    auth_rt.auto_rag().step_bucket_jobs(16)?;
    assert!(matches!(
        table_router.get_table_schema(g0_id),
        Err(Error::NotFound)
    ));
    assert_eq!(
        query_doc_chunks(table_router.as_ref(), g1_id, "k4docs", "f-00.txt")?,
        1
    );
    let _ = workers.shutdown();
    Ok(())
}
