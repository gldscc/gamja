use crate::{
    auto_rag::{
        AutoRagWorker, ChunkEmbedder, ContentFormat, FastCdcParams, approx_token_count,
        chunk_bytes, chunk_text, ensure_rag_table, split_fastcdc_source_chunks,
        stream_chunk_reader,
    },
    engine::TableEngine,
};
use contracts::{
    auto_rag::{AUTO_RAG_DLQ_PREFIX, AutoRagPolicy, CreateAutoRagPolicyReq, EmbedEndpointConfig},
    events::{CloudEvent, EventSeverity},
    table::{FusionStrategy, HybridQueryReq, KeyScalar, TableId, VectorSearchPort},
};
use model::{Error, Result};
use serde_json::json;
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

fn open_test_store(path: &std::path::Path, size_bytes: u64) -> Result<Arc<Store>> {
    let group = Group::create_image(path, size_bytes)?;
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

struct CountingMockEmbedder {
    dim: usize,
    fail: AtomicBool,
    batch_calls: AtomicUsize,
    embedded_items: AtomicUsize,
}

impl CountingMockEmbedder {
    fn new(dim: usize, fail: bool) -> Self {
        Self {
            dim,
            fail: AtomicBool::new(fail),
            batch_calls: AtomicUsize::new(0),
            embedded_items: AtomicUsize::new(0),
        }
    }
}

impl ChunkEmbedder for CountingMockEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err(Error::Backend("simulated embedding endpoint 503".into()));
        }
        self.embedded_items
            .fetch_add(texts.len(), Ordering::Relaxed);
        Ok(texts
            .iter()
            .map(|text| {
                let mut vec = vec![0.0f32; self.dim];
                let h = blake3::hash(text.as_bytes());
                let b = h.as_bytes();
                for (i, slot) in vec.iter_mut().enumerate() {
                    *slot = (f32::from(b[i % 32]) / 255.0) + 0.01;
                }
                let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
                for slot in &mut vec {
                    *slot /= norm;
                }
                vec
            })
            .collect())
    }
}

fn bm25_policy(id: &str, bucket: &str, table: &str) -> AutoRagPolicy {
    CreateAutoRagPolicyReq {
        policy_id: id.to_owned(),
        source_bucket: bucket.to_owned(),
        prefix_filter: "docs/".to_owned(),
        target_table: table.to_owned(),
        vector_index_name: None,
        sparse_index_name: Some("rag_bm25".to_owned()),
        chunk_tokens: 64,
        chunk_overlap: 12,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 8 * 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)
    .expect("valid bm25 policy")
}

#[test]
fn chunker_handles_korean_cjk_markdown_json_emojis_and_binary_safely() -> Result<()> {
    let policy = bm25_policy("chunk-test", "kb", "rag_chunks_tbl");

    // 1. Markdown with Korean, English, emojis, and code fence.
    let md = "# 감자 스토리지 아키텍처 🚀\n\n\
        감자(Gamja)는 Rust 기반 분산 스토리지 엔진입니다. 서울역과 부산역 데이터를 안전하게 저장합니다.\n\n\
        ## FastCDC & Auto-RAG\n\n\
        ```rust\nfn main() { println!(\"hello 감자 🌍\"); }\n```\n\n\
        한국어 토크나이저는 2-gram CJK 인덱싱을 통해 외부 API 비용 없이 검색을 지원합니다. \
        추가 문단으로 오버랩과 토큰 상한을 테스트합니다. 가나다라마바사아자차카타파하!";
    let md_chunks = chunk_bytes(
        md.as_bytes(),
        Some("text/markdown"),
        "docs/arch.md",
        &policy,
    )?;
    assert!(md_chunks.len() >= 2);
    for (idx, chunk) in md_chunks.iter().enumerate() {
        assert_eq!(chunk.index, idx);
        assert!(!chunk.text.is_empty());
        assert!(md.is_char_boundary(chunk.byte_start));
        assert!(md.is_char_boundary(chunk.byte_end));
        assert!(approx_token_count(&chunk.text) > 0);
    }

    // 2. JSON array records split cleanly.
    let json_doc = serde_json::to_string(&vec![
        json!({"id": 1, "title": "서울 데이터센터 장애 복구 가이드", "body": "a ".repeat(40)}),
        json!({"id": 2, "title": "NVMe-oF TCP Target Tuning", "body": "b ".repeat(40)}),
        json!({"id": 3, "title": "SPFresh Vector Compaction", "body": "c ".repeat(40)}),
    ])
    .expect("json serialize");
    let json_chunks = chunk_text(&json_doc, ContentFormat::Json, 48, 8);
    assert!(json_chunks.len() >= 2);

    // 3. Empty and binary payloads produce 0 chunks without panics.
    assert!(chunk_bytes(b"", Some("text/plain"), "docs/empty.txt", &policy)?.is_empty());
    assert!(
        chunk_bytes(
            &[0x89, b'P', b'N', b'G', 0x00, 0xff, 0xfe, 0x00],
            Some("image/png"),
            "docs/logo.png",
            &policy,
        )?
        .is_empty()
    );

    // 4. Streaming reader enforces max_object_bytes cap.
    let mut small_policy = policy;
    small_policy.max_object_bytes = 32;
    let mut cursor = Cursor::new("x".repeat(128).into_bytes());
    let err = stream_chunk_reader(
        &mut cursor,
        Some("text/plain"),
        "docs/big.txt",
        &small_policy,
    )
    .expect_err("must reject payload exceeding max_object_bytes");
    assert!(matches!(err, Error::InvalidArgument(_)));
    Ok(())
}

#[test]
fn incremental_fastcdc_diff_skips_unchanged_chunks_and_embeds_only_modified() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("rag-diff.img"), 32 << 20)?;
    let engine = TableEngine::new(store);

    let policy = CreateAutoRagPolicyReq {
        policy_id: "hybrid-diff".into(),
        source_bucket: "docs-bucket".into(),
        prefix_filter: "guides/".into(),
        target_table: "rag_hybrid_tbl".into(),
        vector_index_name: Some("rag_vec".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 512,
        chunk_overlap: 32,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:11434/api/embeddings".into(),
            model: "nomic-embed-text".into(),
            api_key: Some("secret-token-9999".into()),
            dimensions: 4,
            allow_local_loopback: true,
        }),
        max_object_bytes: 16 * 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;

    ensure_rag_table(&engine, TableId(801), &policy)?;
    let embedder = Arc::new(CountingMockEmbedder::new(4, false));
    // Use 4 KiB target FastCDC chunks for a fast multi-chunk test (> 40 KiB doc).
    let cdc_params = FastCdcParams::new(2048, 4096, 8192);
    let worker =
        AutoRagWorker::new(engine.clone(), embedder.clone()).with_fastcdc_params(cdc_params);
    worker.upsert_policy(&policy)?;

    // Build a deterministic ~35 KiB multi-paragraph document across multiple FastCDC chunks.
    let mut doc_paragraphs: Vec<String> = (0..250)
        .map(|i| {
            format!(
                "## Section {i:03}\nParagraph {i:03} explains Gamja distributed storage, FastCDC deduplication, and NVMe block placement token_{i:04}.\n\n",
            )
        })
        .collect();
    let doc_v1 = doc_paragraphs.concat();
    let cdc_v1 = split_fastcdc_source_chunks(doc_v1.as_bytes(), cdc_params);
    assert!(cdc_v1.len() >= 4, "expected >= 4 FastCDC source chunks");

    let put_v1 = CloudEvent::new(
        "evt-v1",
        "gamja/s3",
        "object.put",
        1_700_000_001_000,
        "docs-bucket/guides/manual.md",
        EventSeverity::Info,
        json!({
            "bucket": "docs-bucket",
            "key": "guides/manual.md",
            "etag": "etag-v1",
            "content_type": "text/markdown"
        }),
    );
    let out1 = worker.process_cloud_event(&put_v1, Some(doc_v1.as_bytes()))?;
    assert_eq!(out1.len(), 1);
    assert!(out1[0].succeeded);
    let initial_embeds = embedder.embedded_items.load(Ordering::Relaxed);
    assert!(initial_embeds >= 4);

    // Re-putting unchanged content must perform 0 embedding calls.
    let before_noop = embedder.embedded_items.load(Ordering::Relaxed);
    let put_same = CloudEvent::new(
        "evt-same",
        "gamja/s3",
        "object.put",
        1_700_000_002_000,
        "docs-bucket/guides/manual.md",
        EventSeverity::Info,
        json!({
            "bucket": "docs-bucket",
            "key": "guides/manual.md",
            "etag": "etag-v1",
            "content_type": "text/markdown"
        }),
    );
    let out_same = worker.process_cloud_event(&put_same, Some(doc_v1.as_bytes()))?;
    assert_eq!(embedder.embedded_items.load(Ordering::Relaxed), before_noop);
    assert!(out_same[0].skipped_unchanged_chunks > 0);
    assert_eq!(out_same[0].indexed_chunks, 0);

    // Modify ONLY 1 paragraph in the document -> unchanged FastCDC chunks are skipped!
    doc_paragraphs[120] = "## Section 120\nUpdated paragraph 120 adds Korean 감자 자동 색인 support and new vector sync details.\n\n".to_owned();
    let doc_v2 = doc_paragraphs.concat();
    let before_v2 = embedder.embedded_items.load(Ordering::Relaxed);
    let put_v2 = CloudEvent::new(
        "evt-v2",
        "gamja/s3",
        "object.put",
        1_700_000_003_000,
        "docs-bucket/guides/manual.md",
        EventSeverity::Info,
        json!({
            "bucket": "docs-bucket",
            "key": "guides/manual.md",
            "etag": "etag-v2",
            "content_type": "text/markdown"
        }),
    );
    let out_v2 = worker.process_cloud_event(&put_v2, Some(doc_v2.as_bytes()))?;
    assert!(out_v2[0].succeeded);
    let delta_embeds = embedder.embedded_items.load(Ordering::Relaxed) - before_v2;
    assert!(
        delta_embeds > 0 && delta_embeds < initial_embeds,
        "expected partial embedding only for changed chunks: delta={delta_embeds}, initial={initial_embeds}"
    );
    assert!(
        out_v2[0].skipped_unchanged_chunks > 0,
        "expected skipped_unchanged_chunks > 0"
    );

    // Status API must mask secret.
    let status = worker.status("hybrid-diff")?;
    assert_eq!(
        status
            .policy
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_deref()),
        Some("****9999")
    );
    assert!(status.stats.skipped_unchanged_chunks > 0);
    Ok(())
}

#[test]
fn zero_egress_bm25_end_to_end_put_search_and_atomic_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("rag-bm25.img"), 32 << 20)?;
    let engine = TableEngine::new(store.clone());

    let policy = bm25_policy("zero-egress-bm25", "knowledge", "rag_zero_egress");
    let schema = ensure_rag_table(&engine, TableId(802), &policy)?;
    let worker = AutoRagWorker::zero_egress(engine.clone());
    worker.upsert_policy(&policy)?;

    let body_md = "# 서울역 분산 스토리지 가이드\n\n\
        서울역 고속철도 관제 시스템은 rust nvme storage 엔진으로 실시간 로그를 저장합니다.\n\n\
        ## 장애 복구 절차\n\n\
        장애 시 raft consensus 리더를 선출하고 WAL을 재생합니다.";
    let put_evt = CloudEvent::new(
        "evt-put-1",
        "gamja/s3",
        "object.put",
        1_700_000_010_000,
        "knowledge/docs/seoul-guide.md",
        EventSeverity::Info,
        json!({
            "bucket": "knowledge",
            "key": "docs/seoul-guide.md",
            "etag": "etag-ko-1",
            "content_type": "text/markdown"
        }),
    );
    let put_out = worker.process_cloud_event(&put_evt, Some(body_md.as_bytes()))?;
    assert_eq!(put_out.len(), 1);
    assert!(put_out[0].succeeded);
    assert!(put_out[0].indexed_chunks >= 1);

    // Korean BM25 search finds the indexed chunk with 0 external embedding API calls.
    let ko_hits = engine.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("rag_bm25".into()),
        sparse_vector: None,
        text_query: Some("서울역 고속철도".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(!ko_hits.items.is_empty());
    assert_eq!(
        ko_hits.items[0].key.pk,
        KeyScalar::String("rag#knowledge#docs/seoul-guide.md".into())
    );

    // English BM25 search also hits cleanly.
    let en_hits = engine.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("rag_bm25".into()),
        sparse_vector: None,
        text_query: Some("rust nvme storage".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(!en_hits.items.is_empty());

    // DeleteObject CloudEvent atomically removes all derived chunk items & index record.
    let del_evt = CloudEvent::new(
        "evt-del-1",
        "gamja/s3",
        "object.delete",
        1_700_000_020_000,
        "knowledge/docs/seoul-guide.md",
        EventSeverity::Info,
        json!({
            "bucket": "knowledge",
            "key": "docs/seoul-guide.md"
        }),
    );
    let del_out = worker.process_cloud_event(&del_evt, None)?;
    assert_eq!(del_out.len(), 1);
    assert!(del_out[0].succeeded);
    assert!(del_out[0].deleted_chunks >= 1);
    assert!(
        worker
            .get_index_record("zero-egress-bm25", "knowledge", "docs/seoul-guide.md")?
            .is_none()
    );

    let after_del = engine.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("rag_bm25".into()),
        sparse_vector: None,
        text_query: Some("서울역 rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(after_del.items.is_empty());

    let stats = worker.stats("zero-egress-bm25")?;
    assert_eq!(stats.indexed_objects, 1);
    assert_eq!(stats.deleted_objects, 1);
    Ok(())
}

#[test]
fn dlq_captures_embedder_failure_and_replay_dlq_recovers_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("rag-dlq.img"), 32 << 20)?;
    let engine = TableEngine::new(store.clone());

    let policy = CreateAutoRagPolicyReq {
        policy_id: "dlq-policy".into(),
        source_bucket: "corpus".into(),
        prefix_filter: "notes/".into(),
        target_table: "rag_dlq_tbl".into(),
        vector_index_name: Some("rag_dense".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            api_key: Some("sk-dlq-test".into()),
            dimensions: 4,
            allow_local_loopback: false,
        }),
        max_object_bytes: 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;
    let schema = ensure_rag_table(&engine, TableId(803), &policy)?;

    // 1. Failing embedder pushes event into `\x82rag_dlq/`.
    let failing_embedder = Arc::new(CountingMockEmbedder::new(4, true));
    let failing_worker = AutoRagWorker::new(engine.clone(), failing_embedder);
    failing_worker.upsert_policy(&policy)?;

    let evt = CloudEvent::new(
        "evt-fail-1",
        "gamja/s3",
        "object.put",
        1_700_000_030_000,
        "corpus/notes/incident.md",
        EventSeverity::Info,
        json!({
            "bucket": "corpus",
            "key": "notes/incident.md",
            "etag": "etag-dlq-1",
            "content_type": "text/markdown"
        }),
    );
    let payload = b"# Incident Postmortem\n\nStorage node recovery and quorum replay verified.";
    let res = failing_worker.process_cloud_event(&evt, Some(payload))?;
    assert_eq!(res.len(), 1);
    assert!(!res[0].succeeded);
    assert!(res[0].dlq_entry_id.is_some());

    let dlq_entries = failing_worker.list_dlq(Some("dlq-policy"))?;
    assert_eq!(dlq_entries.len(), 1);
    assert_eq!(dlq_entries[0].object_key, "notes/incident.md");

    // Verify key exists under `\x82rag_dlq/` in volume::Store.
    let snap = store.snapshot()?;
    let mut dlq_raw_count = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        AUTO_RAG_DLQ_PREFIX,
        None,
        true,
        |_, _| {
            dlq_raw_count += 1;
            Ok(true)
        },
    )?;
    assert_eq!(dlq_raw_count, 1);
    drop(snap);

    let failed_stats = failing_worker.stats("dlq-policy")?;
    assert_eq!(failed_stats.failed_events, 1);
    assert_eq!(failed_stats.dlq_count, 1);
    assert!(failed_stats.last_error.is_some());

    // 2. Healthy worker replays DLQ and clears `\x82rag_dlq/`.
    let healthy_embedder = Arc::new(CountingMockEmbedder::new(4, false));
    let healthy_worker = AutoRagWorker::new(engine.clone(), healthy_embedder);
    let replay = healthy_worker.replay_dlq(Some("dlq-policy"), 32)?;
    assert_eq!(replay.attempted, 1);
    assert_eq!(replay.recovered, 1);
    assert_eq!(replay.still_failing, 0);
    assert!(healthy_worker.list_dlq(Some("dlq-policy"))?.is_empty());

    let recovered_stats = healthy_worker.stats("dlq-policy")?;
    assert_eq!(recovered_stats.dlq_count, 0);
    assert!(recovered_stats.last_error.is_none());
    assert!(recovered_stats.indexed_chunks >= 1);

    // Hybrid query finds the recovered chunk.
    let hits = engine.hybrid_query(&HybridQueryReq {
        table_id: schema.id,
        dense_index: Some("rag_dense".into()),
        dense_vector: Some(vec![0.5, 0.5, 0.5, 0.5]),
        sparse_index: Some("rag_bm25".into()),
        sparse_vector: None,
        text_query: Some("quorum replay".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: false,
    })?;
    assert!(!hits.items.is_empty());
    Ok(())
}
