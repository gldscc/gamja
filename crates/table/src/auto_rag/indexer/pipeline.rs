#![forbid(unsafe_code)]
//! Incremental chunk planning, diffing, cache reuse, and embedding population for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, ChunkEmbedder, IndexObjectRequest, IndexedObjectOutcome, PlannedChunk,
    batch::{apply_batch_ops, build_chunk_write_ops, query_object_items},
    object_partition_key,
};
use crate::auto_rag::{
    chunker::{self, ContentFormat},
    diff::{self, SourceChunk},
    schema::resolve_table_attrs,
};
use contracts::{
    auto_rag::DocChunkIndexRecord,
    table::{AttributeValue, Item, TableName},
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    sync::Arc,
};

impl AutoRagIndexer<'_> {
    /// Incrementally chunk, diff, optionally embed, and upsert object chunks into `target_table`.
    pub fn index_object(&self, req: IndexObjectRequest<'_>) -> Result<IndexedObjectOutcome> {
        validate_object_request(&req)?;

        let table_name = TableName::parse(&req.policy.target_table)?;
        let schema = self.target.get_table_schema_by_name(&table_name)?;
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
        let existing_items = query_object_items(self.target, &schema, &pk)?;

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
            populate_missing_embeddings(
                &mut planned,
                self.embedder,
                self.embed_batch_size,
                *expected_dim,
            )?;
        }

        let (ops, chunk_item_keys, indexed_chunks) =
            build_chunk_write_ops(&req, &attrs, &pk, planned, by_sk);
        apply_batch_ops(self.target, schema.id, ops)?;

        Ok(IndexedObjectOutcome {
            record: build_chunk_record(&req, diff_res.new_hashes, chunk_item_keys),
            indexed_chunks,
            skipped_unchanged_chunks,
        })
    }
}

/// Coalesce identical missing texts over the whole bounded plan, not just each provider batch.
/// Each plan belongs to one indexing request and embedder configuration, so exact text equality
/// is sufficient here and no identity or embedding is retained across requests.
fn populate_missing_embeddings(
    planned: &mut [PlannedChunk],
    embedder: &dyn ChunkEmbedder,
    batch_size: usize,
    expected_dim: usize,
) -> Result<()> {
    let mut unique_missing = Vec::new();
    let mut duplicate_missing = Vec::new();
    {
        // Keep first occurrence order for batching and borrow the actual text (no digest
        // collisions or extra text allocations). Drop the lookup before mutating the plan.
        let mut first_by_text = HashMap::new();
        for (idx, chunk) in planned.iter().enumerate() {
            if chunk.cached_emb.is_some() {
                continue;
            }
            match first_by_text.entry(chunk.text.as_ref()) {
                Entry::Vacant(entry) => {
                    entry.insert(idx);
                    unique_missing.push(idx);
                }
                Entry::Occupied(entry) => duplicate_missing.push((idx, *entry.get())),
            }
        }
    }

    for batch in unique_missing.chunks(batch_size) {
        let texts: Vec<&str> = batch.iter().map(|&i| &*planned[i].text).collect();
        let vecs = embedder.embed_batch(&texts)?;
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
            planned[idx].cached_emb = Some(Arc::from(vec));
        }
    }
    for (idx, representative) in duplicate_missing {
        planned[idx].cached_emb = planned[representative].cached_emb.clone();
    }
    Ok(())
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
        let src_hash: Arc<str> = Arc::from(src.blake3_hex.as_str());
        if is_unchanged && let Some(cached_list) = input.by_source_hash.get(&src.blake3_hex) {
            for cached in cached_list {
                skipped_unchanged_chunks = skipped_unchanged_chunks.saturating_add(1);
                planned.push(PlannedChunk {
                    text: Arc::clone(&cached.body),
                    chunk_hash: Arc::clone(&cached.chunk_hash),
                    source_chunk_hash: Arc::clone(&src_hash),
                    cached_emb: cached.emb.as_ref().map(Arc::clone),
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
            let ch_hash: Arc<str> = Arc::from(diff::blake3_hex(tc.text.as_bytes()));
            let cached_emb = if let Some(cached) = input.by_chunk_hash.get(&*ch_hash) {
                if !input.requires_dense_emb || cached.emb.is_some() {
                    skipped_unchanged_chunks = skipped_unchanged_chunks.saturating_add(1);
                }
                cached.emb.as_ref().map(Arc::clone)
            } else {
                None
            };
            planned.push(PlannedChunk {
                text: Arc::from(tc.text),
                chunk_hash: ch_hash,
                source_chunk_hash: Arc::clone(&src_hash),
                cached_emb,
            });
        }
    }
    (planned, skipped_unchanged_chunks)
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
    chunk_hash: Arc<str>,
    body: Arc<str>,
    emb: Option<Arc<[f32]>>,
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
        let body_arc: Arc<str> = Arc::from(body.as_str());
        let chunk_hash: Arc<str> = match item.get("chunk_hash") {
            Some(AttributeValue::S(h)) => Arc::from(h.as_str()),
            _ => Arc::from(diff::blake3_hex(body.as_bytes())),
        };
        let emb: Option<Arc<[f32]>> = vec_attr_dim.and_then(|(attr, dim)| match item.get(attr) {
            Some(AttributeValue::V(v)) if v.len() == *dim => Some(Arc::from(v.as_slice())),
            _ => None,
        });
        let mode_satisfied = vec_attr_dim.is_none() || emb.is_some();
        if mode_satisfied && let Some(AttributeValue::S(src_hash)) = item.get("source_chunk_hash") {
            by_source_hash
                .entry(src_hash.clone())
                .or_default()
                .push(CachedChunk {
                    chunk_hash: Arc::clone(&chunk_hash),
                    body: Arc::clone(&body_arc),
                    emb: emb.as_ref().map(Arc::clone),
                });
        }
        by_chunk_hash
            .entry(chunk_hash.as_ref().to_owned())
            .or_insert(CachedChunk {
                chunk_hash,
                body: body_arc,
                emb,
            });
    }
    (by_sk, by_source_hash, by_chunk_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_rag::indexer::PolicyRevisionSuperseded;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct CountingEmbedder {
        calls: Mutex<Vec<Vec<String>>>,
        fail_on_call: Option<usize>,
    }

    impl CountingEmbedder {
        fn embedding(text: &str) -> Vec<f32> {
            vec![text.len() as f32, text.bytes().map(f32::from).sum()]
        }
    }

    impl ChunkEmbedder for CountingEmbedder {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            let mut calls = self.calls.lock();
            calls.push(texts.iter().map(|text| (*text).to_owned()).collect());
            if self.fail_on_call == Some(calls.len()) {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            Ok(texts.iter().map(|text| Self::embedding(text)).collect())
        }
    }

    fn chunk(text: &str) -> PlannedChunk {
        let hash = diff::blake3_hex(text.as_bytes());
        PlannedChunk {
            text: Arc::from(text),
            chunk_hash: Arc::from(hash.as_str()),
            source_chunk_hash: Arc::from(hash),
            cached_emb: None,
        }
    }

    #[test]
    fn coalesces_missing_texts_across_batches_and_preserves_cached_slots() -> Result<()> {
        let embedder = CountingEmbedder::default();
        let cached_emb: Arc<[f32]> = Arc::from([7.0, 9.0]);
        let mut cached = chunk("cached");
        cached.cached_emb = Some(Arc::clone(&cached_emb));
        // Ten separately planned copies of the boilerplate, interleaved with distinct texts.
        let mut planned = vec![
            cached,
            chunk("boilerplate"),
            chunk("other"),
            chunk("boilerplate"),
            chunk("third"),
        ];
        planned.extend((0..8).map(|_| chunk("boilerplate")));

        populate_missing_embeddings(&mut planned, &embedder, 2, 2)?;

        assert_eq!(
            *embedder.calls.lock(),
            [vec!["boilerplate", "other"], vec!["third"]]
        );
        assert!(Arc::ptr_eq(
            planned[0].cached_emb.as_ref().unwrap(),
            &cached_emb
        ));
        let shared = planned[1].cached_emb.as_ref().unwrap();
        for slot in &planned[1..] {
            let emb = slot.cached_emb.as_ref().unwrap();
            assert_eq!(&**emb, CountingEmbedder::embedding(&slot.text));
            if &*slot.text == "boilerplate" {
                assert!(Arc::ptr_eq(emb, shared));
            }
        }

        // Warm and empty plans must not make empty or redundant requests.
        populate_missing_embeddings(&mut planned, &embedder, 2, 2)?;
        populate_missing_embeddings(&mut [], &embedder, 2, 2)?;
        assert_eq!(embedder.calls.lock().len(), 2);

        // Even the same embedder must recompute for an independent fresh plan.
        let mut fresh = [chunk("boilerplate"), chunk("boilerplate")];
        populate_missing_embeddings(&mut fresh, &embedder, 1, 2)?;
        assert_eq!(embedder.calls.lock()[2], ["boilerplate"]);
        assert_eq!(embedder.calls.lock().len(), 3);
        assert!(Arc::ptr_eq(
            fresh[0].cached_emb.as_ref().unwrap(),
            fresh[1].cached_emb.as_ref().unwrap()
        ));
        assert!(!Arc::ptr_eq(
            fresh[0].cached_emb.as_ref().unwrap(),
            planned[1].cached_emb.as_ref().unwrap()
        ));
        Ok(())
    }

    struct FixedResponseEmbedder(Vec<Vec<f32>>);

    impl ChunkEmbedder for FixedResponseEmbedder {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            assert_eq!(texts, ["repeated"]);
            Ok(self.0.clone())
        }
    }

    #[test]
    fn rejects_invalid_unique_embedding_responses_before_fanout() {
        for response in [vec![], vec![vec![1.0, 2.0], vec![3.0, 4.0]]] {
            let mut planned = [chunk("repeated"), chunk("repeated")];
            let error =
                populate_missing_embeddings(&mut planned, &FixedResponseEmbedder(response), 32, 2)
                    .unwrap_err();
            assert!(matches!(error, Error::Backend(_)));
            assert!(planned.iter().all(|slot| slot.cached_emb.is_none()));
        }
        for response in [
            vec![vec![1.0]],
            vec![vec![f32::NAN, 2.0]],
            vec![vec![1.0, f32::INFINITY]],
        ] {
            let mut planned = [chunk("repeated"), chunk("repeated")];
            let error =
                populate_missing_embeddings(&mut planned, &FixedResponseEmbedder(response), 32, 2)
                    .unwrap_err();
            assert!(matches!(error, Error::InvalidArgument(_)));
            assert!(planned.iter().all(|slot| slot.cached_emb.is_none()));
        }
    }

    #[test]
    fn propagates_later_batch_fencing_error_without_fanout() {
        let embedder = CountingEmbedder {
            fail_on_call: Some(2),
            ..Default::default()
        };
        let mut planned = [
            chunk("first"),
            chunk("first"),
            chunk("second"),
            chunk("third"),
        ];
        let error = populate_missing_embeddings(&mut planned, &embedder, 1, 2).unwrap_err();
        assert!(PolicyRevisionSuperseded::is_err(&error));
        assert_eq!(*embedder.calls.lock(), [vec!["first"], vec!["second"]]);
        assert!(planned[1..].iter().all(|slot| slot.cached_emb.is_none()));
    }
}
