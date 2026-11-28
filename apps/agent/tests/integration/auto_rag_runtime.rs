//! Integration tests for `apps/agent` P2 Auto-RAG runtime (`AutoRagWorker`,
//! `__gamja_auto_rag` `StateStore` ingestion, Mode 1 Zero-Egress BM25, Mode 2
//! `/v1/embeddings` incremental diffing, and DLQ replay).

use super::table_vector_runtime::free_agent_config;
use contracts::{
    ObjectService, StateStore,
    auto_rag::{AutoRagPolicy, CreateAutoRagPolicyReq, EmbedEndpointConfig},
    events::{CloudEvent, EventSeverity},
    table::{FusionStrategy, HybridQueryReq, KeyScalar, TableId, VectorSearchPort},
};
use gamja_agent::{AgentNode, table_runtime::AUTO_RAG_STATE_NS};
use model::{DatasetId, ObjectCondition, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use table::auto_rag::FastCdcParams;
use transport::{ClientConfig, ObjectClient, StateClient, TableClient};
use volume::Limits;

fn open_agent_with_bucket(
    image: &std::path::Path,
    bucket: &str,
    dataset: u64,
) -> Result<AgentNode> {
    drop(pool::Pool::create_image(
        image,
        64 << 20,
        Limits::default(),
    )?);
    let mut cfg = free_agent_config(image, false);
    cfg.buckets = BTreeMap::from([(bucket.to_owned(), dataset)]);
    AgentNode::start(cfg)
}

fn put_cloud_event(id: &str, bucket: &str, key: &str, etag: &str) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        1_700_000_001_000,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        json!({
            "bucket": bucket,
            "key": key,
            "etag": etag,
            "content_type": "text/markdown",
            "dataset_id": 10,
        }),
    )
}

fn delete_cloud_event(id: &str, bucket: &str, key: &str) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        "io.gamja.storage.object.delete",
        1_700_000_002_000,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        json!({
            "bucket": bucket,
            "key": key,
            "dataset_id": 10,
        }),
    )
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    cond()
}

struct MockEmbedServer {
    addr: std::net::SocketAddr,
    fail: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    embedded_items: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockEmbedServer {
    fn start(expected_token: &'static str, dim: usize) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let fail = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let embedded_items = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let fail_c = Arc::clone(&fail);
        let calls_c = Arc::clone(&calls);
        let items_c = Arc::clone(&embedded_items);
        let stop_c = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        while let Ok(n) = stream.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if header_end.is_none()
                                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let head = String::from_utf8_lossy(&raw[..pos]);
                                for line in head.split("\r\n") {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(end) = header_end
                                && raw.len() >= end + content_len
                            {
                                break;
                            }
                        }
                        let Some(end) = header_end else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&raw[..end]);
                        assert!(head.contains("POST /v1/embeddings HTTP/1.1"));
                        let expected_auth = format!("Bearer {expected_token}");
                        assert!(
                            head.split("\r\n").any(|line| {
                                line.split_once(':').is_some_and(|(name, val)| {
                                    name.eq_ignore_ascii_case("authorization")
                                        && val.trim() == expected_auth
                                })
                            }),
                            "missing expected bearer token in request headers"
                        );
                        calls_c.fetch_add(1, Ordering::Relaxed);

                        if fail_c.load(Ordering::Relaxed) {
                            let body = format!("simulated 503 for {expected_token}");
                            let resp = format!(
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            continue;
                        }

                        let req_json: Value = serde_json::from_slice(&raw[end..end + content_len])
                            .expect("valid embed JSON");
                        let inputs = req_json["input"].as_array().expect("input array");
                        items_c.fetch_add(inputs.len(), Ordering::Relaxed);
                        let data: Vec<Value> = inputs
                            .iter()
                            .enumerate()
                            .map(|(idx, val)| {
                                let text = val.as_str().unwrap_or("");
                                let h = blake3::hash(text.as_bytes());
                                let b = h.as_bytes();
                                let mut vec = vec![0.0f32; dim];
                                for (i, slot) in vec.iter_mut().enumerate() {
                                    *slot = (f32::from(b[i % 32]) / 255.0) + 0.01;
                                }
                                let norm: f32 =
                                    vec.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
                                for slot in &mut vec {
                                    *slot /= norm;
                                }
                                json!({ "index": idx, "embedding": vec })
                            })
                            .collect();
                        let resp_body = serde_json::to_vec(&json!({ "data": data })).unwrap();
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes());
                        let _ = stream.write_all(&resp_body);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            fail,
            calls,
            embedded_items,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for MockEmbedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn agent_p2_auto_rag_bm25_lifecycle_put_search_and_atomic_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = open_agent_with_bucket(&dir.path().join("rag-bm25.img"), "knowledge", 10)?;
    let rt = node.table_runtime().expect("table runtime");

    let policy: AutoRagPolicy = CreateAutoRagPolicyReq {
        policy_id: "zero-egress-bm25".into(),
        source_bucket: "knowledge".into(),
        prefix_filter: "docs/".into(),
        target_table: "rag_bm25_docs".into(),
        vector_index_name: None,
        sparse_index_name: Some("rag_bm25_idx".into()),
        chunk_tokens: 64,
        chunk_overlap: 12,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 8 * 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;
    let schema = rt.ensure_auto_rag_table(TableId(970), &policy)?;
    rt.upsert_auto_rag_policy(&policy)?;

    let cfg = ClientConfig::new(node.rpc_addr(), "gamja-agent-table-vector-runtime-32b");
    let obj_client = ObjectClient::with_config(cfg.clone(), 1)?.with_scope("user")?;
    let rag_state = StateClient::with_config(cfg.clone(), AUTO_RAG_STATE_NS)?;
    let tbl_client = TableClient::with_config(cfg)?;

    let body = "# 서울역 분산 스토리지 가이드\n\n\
        서울역 고속철도 관제 시스템은 rust nvme storage 엔진으로 실시간 로그를 저장합니다.";
    obj_client.put_object_bytes(
        DatasetId(10),
        "docs/seoul.md",
        body.as_bytes(),
        ObjectCondition::Any,
        &[],
    )?;

    // Push lightweight CloudEvent (payload omitted!) over :7000 __gamja_auto_rag.
    let put_evt = put_cloud_event("evt-bm25-1", "knowledge", "docs/seoul.md", "etag-1");
    rag_state.save(
        &format!("event/{}", put_evt.id),
        &put_evt.to_json()?.into_bytes(),
    )?;

    // Background P2 worker (`gamja-tbl-rag`) picks it up asynchronously and indexes chunks.
    assert!(
        wait_until(Duration::from_secs(5), || {
            rt.auto_rag_status("zero-egress-bm25")
                .is_ok_and(|s| s.stats.indexed_objects >= 1 && s.stats.indexed_chunks >= 1)
        }),
        "timed out waiting for P2 AutoRagWorker to index object"
    );

    let hits = tbl_client.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("rag_bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("서울역 rust nvme".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(
        !hits.items.is_empty(),
        "expected BM25 hits after P2 indexing"
    );
    assert_eq!(
        hits.items[0].key.pk,
        KeyScalar::String("rag#knowledge#docs/seoul.md".into())
    );

    // DeleteObject + object.delete CloudEvent -> atomic cleanup leaves 0 hits!
    obj_client.delete_object(DatasetId(10), "docs/seoul.md", ObjectCondition::Any)?;
    let del_evt = delete_cloud_event("evt-bm25-del", "knowledge", "docs/seoul.md");
    rag_state.save(
        &format!("event/{}", del_evt.id),
        &del_evt.to_json()?.into_bytes(),
    )?;

    assert!(
        wait_until(Duration::from_secs(5), || {
            rt.auto_rag_status("zero-egress-bm25")
                .is_ok_and(|s| s.stats.deleted_objects >= 1)
        }),
        "timed out waiting for P2 AutoRagWorker to delete chunks"
    );

    let after_del = tbl_client.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("rag_bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("서울역 rust nvme".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: true,
        include_item: false,
        explain: false,
    })?;
    assert!(
        after_del.items.is_empty(),
        "expected 0 hits after DeleteObject cleanup, got {}",
        after_del.items.len()
    );

    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_p2_auto_rag_mode2_incremental_embeddings_and_dlq_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mock = MockEmbedServer::start("sk-agent-rag-secret-9999", 4)?;
    let node = open_agent_with_bucket(&dir.path().join("rag-mode2.img"), "docs-bucket", 10)?;
    let rt = node.table_runtime().expect("table runtime");
    rt.auto_rag()
        .set_fastcdc_params(FastCdcParams::new(2048, 4096, 8192));

    let policy: AutoRagPolicy = CreateAutoRagPolicyReq {
        policy_id: "hybrid-mode2".into(),
        source_bucket: "docs-bucket".into(),
        prefix_filter: "guides/".into(),
        target_table: "rag_hybrid_docs".into(),
        vector_index_name: Some("rag_dense_idx".into()),
        sparse_index_name: Some("rag_bm25_idx".into()),
        chunk_tokens: 512,
        chunk_overlap: 32,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: format!("http://{}/v1/embeddings", mock.addr),
            model: "nomic-embed-text".into(),
            api_key: Some("sk-agent-rag-secret-9999".into()),
            dimensions: 4,
            allow_local_loopback: true,
        }),
        max_object_bytes: 16 * 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;
    let schema = rt.ensure_auto_rag_table(TableId(971), &policy)?;
    rt.upsert_auto_rag_policy(&policy)?;

    // Secret must be masked on list & status.
    let listed = rt.list_auto_rag_policies()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0]
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_deref()),
        Some("****9999")
    );

    let cfg = ClientConfig::new(node.rpc_addr(), "gamja-agent-table-vector-runtime-32b");
    let obj_client = ObjectClient::with_config(cfg.clone(), 1)?.with_scope("user")?;
    let rag_state = StateClient::with_config(cfg.clone(), AUTO_RAG_STATE_NS)?;
    let tbl_client = TableClient::with_config(cfg)?;

    let mut paragraphs: Vec<String> = (0..250)
        .map(|i| {
            format!(
                "## Section {i:03}\nParagraph {i:03} explains Gamja distributed storage, FastCDC deduplication, and NVMe block placement token_{i:04}.\n\n"
            )
        })
        .collect();
    let doc_v1 = paragraphs.concat();
    obj_client.put_object_bytes(
        DatasetId(10),
        "guides/manual.md",
        doc_v1.as_bytes(),
        ObjectCondition::Any,
        &[],
    )?;
    let evt_v1 = put_cloud_event("evt-m2-v1", "docs-bucket", "guides/manual.md", "etag-v1");
    rag_state.save(
        &format!("event/{}", evt_v1.id),
        &evt_v1.to_json()?.into_bytes(),
    )?;

    assert!(
        wait_until(Duration::from_secs(5), || {
            rt.auto_rag_status("hybrid-mode2")
                .is_ok_and(|s| s.stats.indexed_objects >= 1)
        }),
        "timed out waiting for v1 indexing"
    );
    let v1_embedded = mock.embedded_items.load(Ordering::Relaxed);
    assert!(mock.calls.load(Ordering::Relaxed) >= 1);
    assert!(
        v1_embedded >= 4,
        "expected >= 4 embedded chunks, got {v1_embedded}"
    );

    // Modify ONLY 1 paragraph -> incremental FastCDC re-embeds only changed chunks!
    paragraphs[120] = "## Section 120\nUpdated paragraph 120 adds Korean 감자 자동 색인 support and incremental delta sync.\n\n".to_owned();
    let doc_v2 = paragraphs.concat();
    obj_client.put_object_bytes(
        DatasetId(10),
        "guides/manual.md",
        doc_v2.as_bytes(),
        ObjectCondition::Any,
        &[],
    )?;
    let before_v2 = mock.embedded_items.load(Ordering::Relaxed);
    let evt_v2 = put_cloud_event("evt-m2-v2", "docs-bucket", "guides/manual.md", "etag-v2");
    rag_state.save(
        &format!("event/{}", evt_v2.id),
        &evt_v2.to_json()?.into_bytes(),
    )?;

    assert!(
        wait_until(Duration::from_secs(5), || {
            rt.auto_rag_status("hybrid-mode2")
                .is_ok_and(|s| s.stats.indexed_objects >= 2)
        }),
        "timed out waiting for v2 incremental indexing"
    );
    let delta_embedded = mock.embedded_items.load(Ordering::Relaxed) - before_v2;
    assert!(
        delta_embedded > 0 && delta_embedded < v1_embedded,
        "expected partial re-embedding on incremental update: delta={delta_embedded}, v1={v1_embedded}"
    );
    let st_v2 = rt.auto_rag_status("hybrid-mode2")?;
    assert!(st_v2.stats.skipped_unchanged_chunks > 0);

    // Hybrid query (dense + BM25 RRF) returns the updated Korean/English chunk.
    let hybrid_hits = tbl_client.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: Some("rag_dense_idx".into()),
        dense_vector: Some(vec![0.5, 0.5, 0.5, 0.5]),
        sparse_index: Some("rag_bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("감자 자동 색인".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(!hybrid_hits.items.is_empty());

    // Simulate 503 failure -> DLQ capture without leaking secret -> recover & replay_dlq.
    mock.fail.store(true, Ordering::Relaxed);
    obj_client.put_object_bytes(
        DatasetId(10),
        "guides/fail.md",
        b"Temporary embedding failure document for DLQ replay.",
        ObjectCondition::Any,
        &[],
    )?;
    let evt_fail = put_cloud_event("evt-m2-fail", "docs-bucket", "guides/fail.md", "etag-fail");
    rag_state.save(
        &format!("event/{}", evt_fail.id),
        &evt_fail.to_json()?.into_bytes(),
    )?;

    assert!(
        wait_until(Duration::from_secs(5), || {
            rt.list_auto_rag_dlq(Some("hybrid-mode2"))
                .is_ok_and(|entries| !entries.is_empty())
        }),
        "timed out waiting for DLQ entry"
    );
    let dlq = rt.list_auto_rag_dlq(Some("hybrid-mode2"))?;
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].object_key, "guides/fail.md");
    assert!(
        !dlq[0].error.contains("sk-agent-rag-secret-9999"),
        "secret leaked into DLQ error: {}",
        dlq[0].error
    );

    mock.fail.store(false, Ordering::Relaxed);
    let replay = rt.replay_auto_rag_dlq(Some("hybrid-mode2"), 16)?;
    assert_eq!(replay.attempted, 1);
    assert_eq!(replay.recovered, 1);
    assert_eq!(replay.still_failing, 0);
    assert!(rt.list_auto_rag_dlq(Some("hybrid-mode2"))?.is_empty());

    node.shutdown()?;
    Ok(())
}
