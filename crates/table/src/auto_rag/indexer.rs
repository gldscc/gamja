#![forbid(unsafe_code)]
//! 2-mode Auto-RAG indexing engine (Zero-Egress Local BM25+Payload vs Dense+Sparse Hybrid)
//! with incremental chunk diff reuse and atomic `DeleteObject` cleanup.

use crate::{
    auto_rag::{
        chunker::{self, ContentFormat},
        diff::{self, SourceChunk},
        schema::{ResolvedRagTableAttrs, resolve_table_attrs},
    },
    engine::TableEngine,
};
use contracts::{
    auto_rag::{AutoRagPolicy, DocChunkIndexRecord},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, Item, KeyCondition,
        KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_PARTITION_KEY_BYTES, MAX_QUERY_LIMIT,
        MAX_TRANSACT_WRITE_ITEMS, QueryReq, TableId, TableKey, TableName, TablePort, TableSchema,
        TransactWriteAction, TransactWriteReq,
    },
};
use model::{Error, Result, cdc::FastCdcParams};
use std::collections::{BTreeMap, HashMap};

pub use crate::auto_rag::schema::{default_rag_table_schema, ensure_rag_table};

/// Bounded batch size for P2 dense embedding requests.
pub const DEFAULT_EMBED_BATCH_SIZE: usize = 32;

/// Embedding provider abstraction for Mode 2 dense+sparse hybrid indexing.
///
/// Kept transport-agnostic inside `crates/table` so no HTTP client dependencies enter the
/// storage engine crate; HTTP adapters live in upper gateway/controller crates.
pub trait ChunkEmbedder: Send + Sync {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>>;
}

/// Default zero-egress embedder used when no dense embedding backend is wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEmbedder;

impl ChunkEmbedder for NoopEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        Err(Error::InvalidArgument(
            "dense embedding requested but NoopEmbedder is configured".into(),
        ))
    }
}

/// Deterministic Table partition key (`rag#<bucket>#<object_key>`, hashed if > 2048 bytes).
pub fn object_partition_key(bucket: &str, object_key: &str) -> String {
    let candidate = format!("rag#{bucket}#{object_key}");
    if candidate.len() <= MAX_PARTITION_KEY_BYTES {
        candidate
    } else {
        let mut hasher = blake3::Hasher::new();
        hasher.update(bucket.as_bytes());
        hasher.update(b"\0");
        hasher.update(object_key.as_bytes());
        let digest = hasher.finalize().to_hex();
        format!("rag#{bucket}#h#{digest}")
    }
}

/// Deterministic Table sort key (`chunk#<idx:06>`).
pub fn chunk_sort_key(chunk_index: usize) -> String {
    format!("chunk#{chunk_index:06}")
}

/// Input parameters for [`AutoRagIndexer::index_object`].
#[derive(Clone, Copy, Debug)]
pub struct IndexObjectRequest<'a> {
    pub policy: &'a AutoRagPolicy,
    pub bucket: &'a str,
    pub object_key: &'a str,
    pub etag: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub payload: &'a [u8],
    pub exact_source_chunks: Option<&'a [Vec<u8>]>,
    pub prev_record: Option<&'a DocChunkIndexRecord>,
    pub now_ms: u64,
}

/// Summary returned by [`AutoRagIndexer::index_object`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedObjectOutcome {
    pub record: DocChunkIndexRecord,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
}

#[derive(Clone)]
struct PlannedChunk {
    text: String,
    chunk_hash: String,
    source_chunk_hash: String,
    cached_emb: Option<Vec<f32>>,
}

/// Incremental 2-mode Auto-RAG indexer writing chunk items into `TableEngine`.
pub struct AutoRagIndexer<'a> {
    engine: &'a TableEngine,
    embedder: &'a dyn ChunkEmbedder,
    fastcdc: FastCdcParams,
    embed_batch_size: usize,
}

impl<'a> AutoRagIndexer<'a> {
    pub fn new(
        engine: &'a TableEngine,
        embedder: &'a dyn ChunkEmbedder,
        fastcdc: FastCdcParams,
    ) -> Self {
        Self {
            engine,
            embedder,
            fastcdc,
            embed_batch_size: DEFAULT_EMBED_BATCH_SIZE,
        }
    }

    pub fn with_embed_batch_size(mut self, batch_size: usize) -> Self {
        self.embed_batch_size = batch_size.max(1);
        self
    }

    /// Incrementally chunk, diff, optionally embed, and upsert object chunks into `target_table`.
    pub fn index_object(&self, req: IndexObjectRequest<'_>) -> Result<IndexedObjectOutcome> {
        validate_object_request(&req)?;

        let table_name = TableName::parse(&req.policy.target_table)?;
        let schema = self.engine.get_table_schema_by_name(&table_name)?;
        let attrs = resolve_table_attrs(&schema, req.policy)?;

        let source_chunks: Vec<SourceChunk<'_>> = match req.exact_source_chunks {
            Some(chunks) => diff::from_exact_source_chunks(chunks),
            None => diff::split_fastcdc_source_chunks(req.payload, self.fastcdc),
        };
        let old_hashes = req
            .prev_record
            .map(|r| r.source_chunk_hashes.as_slice())
            .unwrap_or(&[]);
        let diff_res = diff::diff_source_chunks(old_hashes, &source_chunks);

        let pk = object_partition_key(req.bucket, req.object_key);
        let existing_items = query_object_items(self.engine, &schema, &pk)?;

        if diff_res.exact_match
            && all_items_satisfy_mode(&existing_items, attrs.vec_attr_dim.as_ref())
        {
            let chunk_item_keys = req
                .prev_record
                .map(|r| r.chunk_item_keys.clone())
                .unwrap_or_default();
            return Ok(IndexedObjectOutcome {
                record: build_chunk_record(&req, diff_res.new_hashes, chunk_item_keys),
                indexed_chunks: 0,
                skipped_unchanged_chunks: existing_items.len() as u64,
            });
        }

        let (by_sk, by_source_hash, by_chunk_hash) = index_existing_items(
            &existing_items,
            &attrs.sk_attr,
            &attrs.body_attr,
            attrs.vec_attr_dim.as_ref(),
        );
        let (mut planned, skipped_unchanged_chunks) = plan_chunks(ChunkPlanInput {
            req: &req,
            source_chunks: &source_chunks,
            unchanged_flags: &diff_res.unchanged_flags,
            by_source_hash: &by_source_hash,
            by_chunk_hash: &by_chunk_hash,
            requires_dense_emb: attrs.vec_attr_dim.is_some(),
        });
        if let Some((_, expected_dim)) = &attrs.vec_attr_dim {
            self.populate_missing_embeddings(&mut planned, *expected_dim)?;
        }

        let (ops, chunk_item_keys, indexed_chunks) =
            build_chunk_write_ops(&req, &attrs, &pk, planned, by_sk);
        apply_batch_ops(self.engine, schema.id, ops)?;

        Ok(IndexedObjectOutcome {
            record: build_chunk_record(&req, diff_res.new_hashes, chunk_item_keys),
            indexed_chunks,
            skipped_unchanged_chunks,
        })
    }

    fn populate_missing_embeddings(
        &self,
        planned: &mut [PlannedChunk],
        expected_dim: usize,
    ) -> Result<()> {
        let missing_indices: Vec<usize> = planned
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.cached_emb.is_none().then_some(i))
            .collect();
        for batch in missing_indices.chunks(self.embed_batch_size) {
            let texts: Vec<&str> = batch.iter().map(|&i| planned[i].text.as_str()).collect();
            let vecs = self.embedder.embed_batch(&texts)?;
            if vecs.len() != batch.len() {
                return Err(Error::backend_message(
                    "ChunkEmbedder returned mismatched embedding count",
                ));
            }
            for (&idx, vec) in batch.iter().zip(vecs) {
                if vec.len() != expected_dim || vec.iter().any(|x| !x.is_finite()) {
                    return Err(Error::InvalidArgument(
                        "ChunkEmbedder returned invalid dimension or non-finite vector".into(),
                    ));
                }
                planned[idx].cached_emb = Some(vec);
            }
        }
        Ok(())
    }

    /// Atomically delete ALL derived chunk items for `(bucket, object_key)` from `target_table`.
    pub fn delete_object_chunks(
        &self,
        policy: &AutoRagPolicy,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<u64> {
        let table_name = TableName::parse(&policy.target_table)?;
        let schema = match self.engine.get_table_schema_by_name(&table_name) {
            Ok(s) => s,
            Err(Error::NotFound) => return Ok(0),
            Err(err) => return Err(err),
        };
        let pk = object_partition_key(bucket, object_key);
        let sk_attr = schema
            .key_schema
            .sort_key
            .as_ref()
            .map(|k| k.name.as_str())
            .unwrap_or("sk");

        let mut keys_to_delete: BTreeMap<(String, String), TableKey> = BTreeMap::new();
        for item in query_object_items(self.engine, &schema, &pk)? {
            if let Some(AttributeValue::S(sk)) = item.get(sk_attr) {
                keys_to_delete.insert(
                    (pk.clone(), sk.clone()),
                    TableKey {
                        pk: KeyScalar::String(pk.clone()),
                        sk: Some(KeyScalar::String(sk.clone())),
                    },
                );
            }
        }
        if let Some(rec) = prev_record {
            for (rec_pk, rec_sk) in &rec.chunk_item_keys {
                keys_to_delete.insert(
                    (rec_pk.clone(), rec_sk.clone()),
                    TableKey {
                        pk: KeyScalar::String(rec_pk.clone()),
                        sk: Some(KeyScalar::String(rec_sk.clone())),
                    },
                );
            }
        }
        if keys_to_delete.is_empty() {
            return Ok(0);
        }
        let count = keys_to_delete.len() as u64;
        let all_keys: Vec<TableKey> = keys_to_delete.into_values().collect();
        if all_keys.len() <= MAX_TRANSACT_WRITE_ITEMS {
            let actions = all_keys
                .into_iter()
                .map(|key| TransactWriteAction::Delete {
                    table_id: schema.id,
                    key,
                    condition: None,
                })
                .collect();
            self.engine.transact_write(&TransactWriteReq {
                client_request_token: None,
                items: actions,
            })?;
        } else {
            let ops = all_keys.into_iter().map(BatchWriteOp::Delete).collect();
            apply_batch_ops(self.engine, schema.id, ops)?;
        }
        Ok(count)
    }
}

fn validate_object_request(req: &IndexObjectRequest<'_>) -> Result<()> {
    req.policy.validate()?;
    let total_bytes = req
        .exact_source_chunks
        .map(|chunks| chunks.iter().map(|c| c.len() as u64).sum::<u64>())
        .unwrap_or(req.payload.len() as u64);
    if total_bytes > req.policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    Ok(())
}

fn build_chunk_record(
    req: &IndexObjectRequest<'_>,
    source_chunk_hashes: Vec<String>,
    chunk_item_keys: Vec<(String, String)>,
) -> DocChunkIndexRecord {
    DocChunkIndexRecord {
        policy_id: req.policy.policy_id.clone(),
        bucket: req.bucket.to_owned(),
        object_key: req.object_key.to_owned(),
        source_etag: req.etag.map(str::to_owned),
        source_chunk_hashes,
        chunk_item_keys,
        updated_at_ms: req.now_ms,
    }
}

struct ChunkPlanInput<'a> {
    req: &'a IndexObjectRequest<'a>,
    source_chunks: &'a [SourceChunk<'a>],
    unchanged_flags: &'a [bool],
    by_source_hash: &'a HashMap<String, Vec<CachedChunk>>,
    by_chunk_hash: &'a HashMap<String, CachedChunk>,
    requires_dense_emb: bool,
}

fn plan_chunks(input: ChunkPlanInput<'_>) -> (Vec<PlannedChunk>, u64) {
    let req = input.req;
    let format = ContentFormat::detect(req.content_type, req.object_key);
    let mut planned: Vec<PlannedChunk> = Vec::new();
    let mut skipped_unchanged_chunks = 0u64;

    for (src, &is_unchanged) in input.source_chunks.iter().zip(input.unchanged_flags.iter()) {
        if is_unchanged && let Some(cached_list) = input.by_source_hash.get(&src.blake3_hex) {
            for cached in cached_list {
                skipped_unchanged_chunks = skipped_unchanged_chunks.saturating_add(1);
                planned.push(PlannedChunk {
                    text: cached.body.clone(),
                    chunk_hash: cached.chunk_hash.clone(),
                    source_chunk_hash: src.blake3_hex.clone(),
                    cached_emb: cached.emb.clone(),
                });
            }
            continue;
        }
        if chunker::is_likely_binary(src.bytes) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(src.bytes) else {
            continue;
        };
        let chunks = chunker::chunk_text(
            text,
            format,
            req.policy.chunk_tokens,
            req.policy.chunk_overlap,
        );
        for tc in chunks {
            let ch_hash = diff::blake3_hex(tc.text.as_bytes());
            let cached_emb = if let Some(cached) = input.by_chunk_hash.get(&ch_hash) {
                if !input.requires_dense_emb || cached.emb.is_some() {
                    skipped_unchanged_chunks = skipped_unchanged_chunks.saturating_add(1);
                }
                cached.emb.clone()
            } else {
                None
            };
            planned.push(PlannedChunk {
                text: tc.text,
                chunk_hash: ch_hash,
                source_chunk_hash: src.blake3_hex.clone(),
                cached_emb,
            });
        }
    }
    (planned, skipped_unchanged_chunks)
}

fn build_chunk_item(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    sk: &str,
    idx: usize,
    chunk: PlannedChunk,
) -> Item {
    let mut item = Item::new();
    item.insert(attrs.pk_attr.clone(), AttributeValue::S(pk.to_owned()));
    item.insert(attrs.sk_attr.clone(), AttributeValue::S(sk.to_owned()));
    item.insert(
        "bucket".to_owned(),
        AttributeValue::S(req.bucket.to_owned()),
    );
    item.insert(
        "object_key".to_owned(),
        AttributeValue::S(req.object_key.to_owned()),
    );
    item.insert(
        "policy_id".to_owned(),
        AttributeValue::S(req.policy.policy_id.clone()),
    );
    item.insert("chunk_index".to_owned(), AttributeValue::N(idx.to_string()));
    item.insert("chunk_hash".to_owned(), AttributeValue::S(chunk.chunk_hash));
    item.insert(
        "source_chunk_hash".to_owned(),
        AttributeValue::S(chunk.source_chunk_hash),
    );
    item.insert(attrs.body_attr.clone(), AttributeValue::S(chunk.text));
    if let (Some((vec_attr, _)), Some(emb)) = (&attrs.vec_attr_dim, chunk.cached_emb) {
        item.insert(vec_attr.clone(), AttributeValue::V(emb));
    }
    item
}

fn build_chunk_write_ops(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    planned: Vec<PlannedChunk>,
    by_sk: BTreeMap<String, Item>,
) -> (Vec<BatchWriteOp>, Vec<(String, String)>, u64) {
    let mut ops: Vec<BatchWriteOp> = Vec::new();
    let mut chunk_item_keys: Vec<(String, String)> = Vec::with_capacity(planned.len());
    let mut indexed_chunks = 0u64;

    for (idx, chunk) in planned.into_iter().enumerate() {
        let sk = chunk_sort_key(idx);
        let item = build_chunk_item(req, attrs, pk, &sk, idx, chunk);
        let unchanged_at_slot = by_sk.get(&sk).is_some_and(|old| old == &item);
        chunk_item_keys.push((pk.to_owned(), sk));
        if !unchanged_at_slot {
            ops.push(BatchWriteOp::Put(item));
            indexed_chunks = indexed_chunks.saturating_add(1);
        }
    }

    for (old_sk, _) in by_sk {
        if !chunk_item_keys.iter().any(|(_, k)| k == &old_sk) {
            ops.push(BatchWriteOp::Delete(TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(old_sk)),
            }));
        }
    }
    (ops, chunk_item_keys, indexed_chunks)
}

fn query_object_items(engine: &TableEngine, schema: &TableSchema, pk: &str) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut start_key = None;
    loop {
        let resp = engine.query(&QueryReq {
            table_id: schema.id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk".to_owned(),
                expr_attr_names: BTreeMap::from([(
                    "#pk".to_owned(),
                    schema.key_schema.partition_key.name.clone(),
                )]),
                expr_attr_values: BTreeMap::from([(
                    ":pk".to_owned(),
                    AttributeValue::S(pk.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: start_key,
        })?;
        items.extend(resp.items);
        match resp.last_evaluated_key {
            Some(next) => start_key = Some(next),
            None => break,
        }
    }
    Ok(items)
}

fn all_items_satisfy_mode(items: &[Item], vec_attr_dim: Option<&(String, usize)>) -> bool {
    let Some((vec_attr, dim)) = vec_attr_dim else {
        return true;
    };
    items.iter().all(|item| {
        matches!(
            item.get(vec_attr),
            Some(AttributeValue::V(v)) if v.len() == *dim
        )
    })
}

struct CachedChunk {
    chunk_hash: String,
    body: String,
    emb: Option<Vec<f32>>,
}

type ExistingIndexMaps = (
    BTreeMap<String, Item>,
    HashMap<String, Vec<CachedChunk>>,
    HashMap<String, CachedChunk>,
);

fn index_existing_items(
    items: &[Item],
    sk_attr: &str,
    body_attr: &str,
    vec_attr_dim: Option<&(String, usize)>,
) -> ExistingIndexMaps {
    let mut by_sk = BTreeMap::new();
    let mut by_source_hash: HashMap<String, Vec<CachedChunk>> = HashMap::new();
    let mut by_chunk_hash: HashMap<String, CachedChunk> = HashMap::new();

    for item in items {
        let Some(AttributeValue::S(sk)) = item.get(sk_attr) else {
            continue;
        };
        by_sk.insert(sk.clone(), item.clone());

        let Some(AttributeValue::S(body)) = item.get(body_attr) else {
            continue;
        };
        let chunk_hash = match item.get("chunk_hash") {
            Some(AttributeValue::S(h)) => h.clone(),
            _ => diff::blake3_hex(body.as_bytes()),
        };
        let emb = vec_attr_dim.and_then(|(attr, dim)| match item.get(attr) {
            Some(AttributeValue::V(v)) if v.len() == *dim => Some(v.clone()),
            _ => None,
        });
        let mode_satisfied = vec_attr_dim.is_none() || emb.is_some();
        if mode_satisfied && let Some(AttributeValue::S(src_hash)) = item.get("source_chunk_hash") {
            by_source_hash
                .entry(src_hash.clone())
                .or_default()
                .push(CachedChunk {
                    chunk_hash: chunk_hash.clone(),
                    body: body.clone(),
                    emb: emb.clone(),
                });
        }
        by_chunk_hash
            .entry(chunk_hash.clone())
            .or_insert(CachedChunk {
                chunk_hash,
                body: body.clone(),
                emb,
            });
    }
    (by_sk, by_source_hash, by_chunk_hash)
}

fn apply_batch_ops(engine: &TableEngine, table_id: TableId, ops: Vec<BatchWriteOp>) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    for chunk in ops.chunks(MAX_BATCH_WRITE_ITEMS) {
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id,
                ops: chunk.to_vec(),
            }],
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::CreateAutoRagPolicyReq;
    use std::sync::Arc;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn index_object_request_indexes_and_skips_unchanged_payload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let group = Group::create_image(dir.path().join("idx-req.img"), 16 << 20)?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let engine = TableEngine::new(store);
        let policy = CreateAutoRagPolicyReq {
            policy_id: "idx-req-policy".into(),
            source_bucket: "docs".into(),
            prefix_filter: "guides/".into(),
            target_table: "rag_idx_req_tbl".into(),
            vector_index_name: None,
            sparse_index_name: Some("rag_bm25".into()),
            chunk_tokens: 64,
            chunk_overlap: 8,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)?;
        ensure_rag_table(&engine, TableId(910), &policy)?;

        let indexer =
            AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
        let payload = b"# Title\n\nFirst paragraph.\n\nSecond paragraph.";

        let first = indexer.index_object(IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/intro.md",
            etag: Some("etag-1"),
            content_type: Some("TEXT/MARKDOWN"),
            payload,
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1_700_000_001_000,
        })?;
        assert!(first.indexed_chunks > 0);
        assert_eq!(first.skipped_unchanged_chunks, 0);
        assert_eq!(first.record.source_etag.as_deref(), Some("etag-1"));

        let second = indexer.index_object(IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/intro.md",
            etag: Some("etag-1"),
            content_type: Some("TEXT/MARKDOWN"),
            payload,
            exact_source_chunks: None,
            prev_record: Some(&first.record),
            now_ms: 1_700_000_002_000,
        })?;
        assert_eq!(second.indexed_chunks, 0);
        assert_eq!(second.skipped_unchanged_chunks, first.indexed_chunks);
        Ok(())
    }
}
