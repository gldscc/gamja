use super::*;
use crate::{
    auto_rag::{schema::resolve_table_attrs, store::idx_key},
    engine::TableEngine,
};
use contracts::{
    auto_rag::{AUTO_RAG_IDX_PREFIX, CreateAutoRagPolicyReq, EmbedEndpointConfig},
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteOp, BatchWriteReq,
        BatchWriteResp, BatchWriteTableOps, CommitTransactReq, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, Item, KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_TRANSACT_WRITE_ITEMS,
        PartitionDirectoryPort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, TableId, TableKey, TableMetricsSnapshot, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use model::{Result, cdc::FastCdcParams};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};
use volume::{Limits, Store, device::Group};

#[test]
fn source_identity_keys_preserve_golden_digests() {
    for (object_key, digest) in [
        (
            "guides/intro.md",
            "614b39a7f0e3c671ff4ae491888cca0474b1b9bcdf60f534df51a62cb0ddf1f9",
        ),
        (
            "guides/한글📚.md",
            "6b36edebf8835c4327527b97bfcc720b1add2ffcd5e2045ba60b5b6852527c8c",
        ),
    ] {
        assert_eq!(
            idx_key("policy", "docs", object_key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
        assert_eq!(
            object_partition_key("docs", object_key),
            format!("rag#docs#{object_key}")
        );
    }
}

#[test]
fn oversized_partition_keys_share_metadata_digest_at_byte_boundary() {
    let below_limit = MAX_PARTITION_KEY_BYTES - "rag#docs#".len() - 1;
    // Both keys are one byte below the limit, although the Unicode key has fewer characters.
    let unicode_key = format!(
        "{}{}",
        "é".repeat(below_limit / 2),
        "a".repeat(below_limit % 2)
    );
    for (mut key, digest) in [
        (
            "a".repeat(below_limit),
            "c0583ce788188032852848788758a409603c852b772fb0a879d2297849442464",
        ),
        (
            unicode_key,
            "904f1ad2d05463ee614d4ed71a57998c65008de3c206c8e5edd126fb3f32a054",
        ),
    ] {
        for expected_len in [MAX_PARTITION_KEY_BYTES - 1, MAX_PARTITION_KEY_BYTES] {
            let candidate = format!("rag#docs#{key}");
            assert_eq!(candidate.len(), expected_len);
            assert_eq!(object_partition_key("docs", &key), candidate);
            key.push('x');
        }
        assert_eq!(format!("rag#docs#{key}").len(), MAX_PARTITION_KEY_BYTES + 1);
        assert_eq!(
            object_partition_key("docs", &key),
            format!("rag#docs#h#{digest}")
        );
        assert_eq!(
            idx_key("policy", "docs", &key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
    }
}

fn test_policy() -> Result<AutoRagPolicy> {
    CreateAutoRagPolicyReq {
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
    .into_policy(1_700_000_000_000)
}

#[test]
fn index_object_request_indexes_and_skips_unchanged_payload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("idx-req.img"), 16 << 20)?;
    let store = Arc::new(Store::new(group, Limits::default())?);
    let engine = TableEngine::new_for_test(store);
    let policy = test_policy()?;
    ensure_rag_table(&engine, TableId(910), &policy)?;

    let indexer = AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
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

/// Applies all requested operations except the last one on a designated batch call.
/// A later retry sees the actual partially updated state in the canonical in-memory fake.
struct PartialAckTarget {
    table: MemTable,
    partial_on_batch: Option<usize>,
    batch_sizes: Mutex<Vec<usize>>,
    payload_allocations: Option<Mutex<PayloadAllocations>>,
}

#[derive(Default)]
struct PayloadAllocations {
    queried: Vec<[(usize, usize); 2]>,
    written: Vec<[(usize, usize); 2]>,
}

fn payload_allocations(item: &Item) -> [(usize, usize); 2] {
    let (AttributeValue::S(body), AttributeValue::V(emb)) = (&item["body"], &item["emb"]) else {
        panic!("expected a dense chunk row");
    };
    [
        (body.as_ptr().addr(), body.capacity()),
        (emb.as_ptr().addr(), emb.capacity() * size_of::<f32>()),
    ]
}

impl PartialAckTarget {
    fn new(policy: &AutoRagPolicy, partial_on_batch: Option<usize>) -> Result<Self> {
        let table = MemTable::new();
        table.create_table(&default_rag_table_schema(TableId(910), policy)?)?;
        Ok(Self {
            table,
            partial_on_batch,
            batch_sizes: Mutex::new(Vec::new()),
            payload_allocations: None,
        })
    }

    fn chunk_count(&self, req: &IndexObjectRequest<'_>) -> Result<usize> {
        let schema = self.get_table_schema_by_name(&TableName::parse(&req.policy.target_table)?)?;
        let pk = object_partition_key(req.bucket, req.object_key);
        Ok(batch::query_object_items(self, &schema, &pk)?.len())
    }
}

impl AutoRagTableTarget for PartialAckTarget {
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.table.get_table_schema_by_name(name)
    }
}

impl TablePort for PartialAckTarget {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        panic!("unexpected put_item")
    }

    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        panic!("unexpected get_item")
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        panic!("unexpected update_item")
    }

    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        panic!("unexpected delete_item")
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let response = self.table.query(req)?;
        if let Some(allocations) = &self.payload_allocations {
            allocations
                .lock()
                .queried
                .extend(response.items.iter().map(payload_allocations));
        }
        Ok(response)
    }

    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        panic!("unexpected batch_get")
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate()?;
        let [entry] = req.tables.as_slice() else {
            panic!("expected single-table batch");
        };
        if let Some(allocations) = &self.payload_allocations {
            allocations
                .lock()
                .written
                .extend(entry.ops.iter().filter_map(|op| match op {
                    BatchWriteOp::Put(item) => Some(payload_allocations(item)),
                    BatchWriteOp::Delete(_) => None,
                }));
        }
        let mut sizes = self.batch_sizes.lock();
        sizes.push(entry.ops.len());
        if self.partial_on_batch != Some(sizes.len()) {
            return self.table.batch_write(req);
        }
        let mut applied = entry.clone();
        let unprocessed = applied.ops.pop().expect("validated non-empty batch");
        if !applied.ops.is_empty() {
            self.table.batch_write(&BatchWriteReq {
                tables: vec![applied],
            })?;
        }
        Ok(BatchWriteResp {
            unprocessed: vec![BatchWriteTableOps {
                table_id: entry.table_id,
                ops: vec![unprocessed],
            }],
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.table.transact_write(req)
    }

    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        panic!("unexpected prepare_transact_item")
    }

    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        panic!("unexpected commit_transact")
    }

    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        panic!("unexpected abort_transact")
    }

    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        panic!("unexpected table_metrics")
    }
}

fn exact_chunks(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| format!("Distinct document chunk {i}.").into_bytes())
        .collect()
}

fn exact_chunk_request<'a>(
    policy: &'a AutoRagPolicy,
    chunks: &'a [Vec<u8>],
) -> IndexObjectRequest<'a> {
    IndexObjectRequest {
        policy,
        bucket: "docs",
        object_key: "guides/chunks.txt",
        etag: Some("etag-1"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    }
}

const DENSE_DIM: usize = 1536;

struct DenseEmbedder;

impl ChunkEmbedder for DenseEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|text| {
                let hash = blake3::hash(text.as_bytes());
                hash.as_bytes()
                    .iter()
                    .cycle()
                    .take(DENSE_DIM)
                    .map(|&b| f32::from(b))
                    .collect()
            })
            .collect())
    }
}

#[test]
fn dense_reorder_reuses_the_queried_payload_allocations_across_batches() -> Result<()> {
    let mut policy = test_policy()?;
    policy.chunk_tokens = 1024;
    policy.dense_embed = Some(EmbedEndpointConfig {
        endpoint_url: "https://embeddings.example.com/v1".into(),
        model: "fixture".into(),
        api_key: None,
        dimensions: DENSE_DIM,
        allow_local_loopback: false,
    });
    let count = 8 * MAX_BATCH_WRITE_ITEMS + 1;
    let mut chunks: Vec<_> = (0..count)
        .map(|idx| {
            format!(
                "Distinct document chunk {idx:03}. {}",
                "payload ".repeat(120)
            )
            .into_bytes()
        })
        .collect();
    let mut target = PartialAckTarget::new(&policy, None)?;
    let initial_req = exact_chunk_request(&policy, &chunks);
    let first = AutoRagIndexer::new(&target, &DenseEmbedder, FastCdcParams::default())
        .index_object(initial_req)?;
    assert_eq!(first.indexed_chunks, count as u64);
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let pk = object_partition_key(initial_req.bucket, initial_req.object_key);
    let mut expected_rows = batch::query_object_items(&target, &schema, &pk)?;
    expected_rows.rotate_left(1);
    for (idx, item) in expected_rows.iter_mut().enumerate() {
        item.insert("sk".into(), AttributeValue::S(chunk_sort_key(idx)));
        item.insert("chunk_index".into(), AttributeValue::N(idx.to_string()));
    }

    chunks.rotate_left(1);
    target.batch_sizes.get_mut().clear();
    target.payload_allocations = Some(Mutex::new(PayloadAllocations::default()));
    let second = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::default())
        .index_object(IndexObjectRequest {
            prev_record: Some(&first.record),
            etag: Some("etag-2"),
            now_ms: first.record.updated_at_ms + 1,
            ..exact_chunk_request(&policy, &chunks)
        })?;
    assert_eq!(second.indexed_chunks, count as u64);
    assert_eq!(second.skipped_unchanged_chunks, count as u64);
    assert_eq!(
        *target.batch_sizes.lock(),
        [vec![MAX_BATCH_WRITE_ITEMS; 8], vec![1]].concat()
    );

    let observed = target.payload_allocations.take().unwrap().into_inner();
    let mut expected = observed.queried;
    assert_eq!(expected.len(), count);
    expected.rotate_left(1);
    // Count the actual large buffers at the query and write boundaries. Each
    // written payload keeps its queried address and capacity, so the move does
    // not add a second live body or vector allocation for any chunk.
    assert_eq!(observed.written, expected);
    assert_eq!(
        batch::query_object_items(&target, &schema, &pk)?,
        expected_rows
    );

    let mut expected_record = first.record;
    expected_record.source_chunk_hashes.rotate_left(1);
    expected_record.source_etag = Some("etag-2".into());
    expected_record.updated_at_ms += 1;
    assert_eq!(second.record, expected_record);
    Ok(())
}

#[test]
fn chunk_write_plan_preserves_put_delete_and_record_keys() -> Result<()> {
    let policy = test_policy()?;
    let req = exact_chunk_request(&policy, &[]);
    let schema = default_rag_table_schema(TableId(910), &policy)?;
    let attrs = resolve_table_attrs(&schema, &policy)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let plan = |texts: &[&'static str]| {
        texts
            .iter()
            .map(|&text| PlannedChunk {
                text: Rc::new(text.to_owned()),
                chunk_hash: Rc::new(text.to_owned()),
                source_chunk_hash: text,
                cached_emb: None,
            })
            .collect()
    };

    for (old, new, puts, deletes) in [
        (
            &["a", "b", "c", "d"][..],
            &["a", "x"][..],
            &[1][..],
            &[2, 3][..],
        ),
        (&["a", "b"], &["a", "x", "c"], &[1, 2], &[]),
        (&["a", "b"], &["a", "x"], &[1], &[]),
        (&["a", "b"], &["a", "b"], &[], &[]),
        (&["a", "b"], &[], &[], &[0, 1]),
        (&[], &["a", "b"], &[0, 1], &[]),
        (&[], &[], &[], &[]),
    ] {
        let (old_ops, _, _) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(old), BTreeMap::new());
        let by_sk = old_ops
            .into_iter()
            .map(|op| {
                let BatchWriteOp::Put(item) = op else {
                    panic!("an initial plan must contain only puts");
                };
                let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
                    panic!("a planned item must have a string sort key");
                };
                (
                    sk.clone(),
                    batch::ExistingItem::new(item, &attrs.body_attr, attrs.vec_attr_dim.as_ref()),
                )
            })
            .collect();

        let (ops, keys, indexed) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(new), by_sk);
        let (new_ops, _, _) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(new), BTreeMap::new());
        let mut expected_ops: Vec<_> = puts.iter().map(|&slot| new_ops[slot].clone()).collect();
        expected_ops.extend(deletes.iter().map(|&slot| {
            BatchWriteOp::Delete(TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(chunk_sort_key(slot))),
            })
        }));
        let expected_keys: Vec<_> = (0..new.len())
            .map(|slot| (pk.clone(), chunk_sort_key(slot)))
            .collect();

        assert_eq!(ops, expected_ops, "{old:?} -> {new:?}");
        assert_eq!(keys, expected_keys, "{old:?} -> {new:?}");
        assert_eq!(indexed, puts.len() as u64, "{old:?} -> {new:?}");
    }
    Ok(())
}

#[test]
fn index_object_retries_unprocessed_stale_slot_delete() -> Result<()> {
    let policy = test_policy()?;
    let chunks = exact_chunks(3);
    let req = exact_chunk_request(&policy, &chunks);
    let target = PartialAckTarget::new(&policy, Some(2))?;
    let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    let first = indexer.index_object(req)?;
    let shrink = IndexObjectRequest {
        exact_source_chunks: Some(&chunks[..1]),
        prev_record: Some(&first.record),
        ..req
    };

    let err = indexer
        .index_object(shrink)
        .expect_err("a stale slot left behind must prevent publishing the new record");
    assert!(
        err.to_string().contains("1 unprocessed operations"),
        "{err}"
    );
    assert_eq!(target.chunk_count(&req)?, 2);

    let recovered = indexer.index_object(shrink)?;
    assert_eq!(recovered.indexed_chunks, 0);
    assert_eq!(
        recovered.record.chunk_item_keys,
        first.record.chunk_item_keys[..1]
    );
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let attrs = resolve_table_attrs(&schema, &policy)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let items = batch::query_object_items(&target, &schema, &pk)?;
    let [retained] = items.as_slice() else {
        panic!("only the retained slot should exist after retry");
    };
    assert_eq!(
        retained.get(&attrs.sk_attr),
        Some(&AttributeValue::S(chunk_sort_key(0)))
    );
    assert_eq!(*target.batch_sizes.lock(), vec![3, 2, 1]);
    Ok(())
}

#[test]
fn index_object_rejects_partial_ack_and_only_counts_writes_on_success() -> Result<()> {
    let policy = test_policy()?;
    let max = MAX_BATCH_WRITE_ITEMS;
    // All-unprocessed singleton and partial acknowledgement in the second of three batches.
    for (count, failed_batch) in [(1, 1), (2 * max + 1, 2)] {
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, Some(failed_batch))?;
        let indexer =
            AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));

        let err = indexer
            .index_object(req)
            .expect_err("partial ack must not publish an outcome");
        let requested = count.min(max);
        assert!(
            err.to_string().contains(&format!(
                "1 unprocessed operations in batch {failed_batch} ({requested} requested)"
            )),
            "{err}"
        );
        assert_eq!(
            *target.batch_sizes.lock(),
            vec![count.min(max); failed_batch]
        );
        let acknowledged = (failed_batch * max).min(count) - 1;
        assert_eq!(target.chunk_count(&req)?, acknowledged);

        // No record was returned on failure. Replanning against existing data counts only new writes.
        let recovered = indexer.index_object(req)?;
        assert_eq!(recovered.indexed_chunks, (count - acknowledged) as u64);
        assert_eq!(recovered.skipped_unchanged_chunks, acknowledged as u64);
        assert_eq!(recovered.record.chunk_item_keys.len(), count);
        assert_eq!(target.chunk_count(&req)?, count);
    }
    Ok(())
}

#[test]
fn index_object_full_ack_respects_batch_boundaries_and_no_op() -> Result<()> {
    let policy = test_policy()?;
    let max = MAX_BATCH_WRITE_ITEMS;
    for (count, expected_batches) in [(max, vec![max]), (max + 1, vec![max, 1])] {
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, None)?;
        let indexer =
            AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));

        let outcome = indexer.index_object(req)?;
        assert_eq!(outcome.indexed_chunks, count as u64);
        assert_eq!(outcome.skipped_unchanged_chunks, 0);
        assert_eq!(outcome.record.chunk_item_keys.len(), count);
        assert_eq!(target.chunk_count(&req)?, count);
        assert_eq!(*target.batch_sizes.lock(), expected_batches);

        let unchanged = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&outcome.record),
            ..req
        })?;
        assert_eq!(unchanged.indexed_chunks, 0);
        assert_eq!(unchanged.skipped_unchanged_chunks, count as u64);
        batch::apply_batch_ops(&target, TableId(910), Vec::new())?;
        assert_eq!(*target.batch_sizes.lock(), expected_batches);
    }
    Ok(())
}

#[test]
fn delete_object_chunks_rejects_partial_ack_above_transaction_limit() -> Result<()> {
    let policy = test_policy()?;
    let count = MAX_TRANSACT_WRITE_ITEMS + 1;
    let max = MAX_BATCH_WRITE_ITEMS;
    let chunks = exact_chunks(count);
    let req = exact_chunk_request(&policy, &chunks);
    let index_batches = count.div_ceil(max);
    let target = PartialAckTarget::new(&policy, Some(index_batches + 2))?;
    let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    assert_eq!(indexer.index_object(req)?.indexed_chunks, count as u64);

    let err = indexer
        .delete_object_chunks(&policy, req.bucket, req.object_key, None)
        .expect_err("partial delete must not return a successful count");
    assert!(
        err.to_string().contains("1 unprocessed operations"),
        "{err}"
    );
    assert_eq!(target.batch_sizes.lock().len(), index_batches + 2);
    let remaining = count - (2 * max - 1);
    assert_eq!(target.chunk_count(&req)?, remaining);

    assert_eq!(
        indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
        remaining as u64
    );
    assert_eq!(target.chunk_count(&req)?, 0);
    assert_eq!(
        indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
        0
    );
    assert_eq!(target.batch_sizes.lock().len(), index_batches + 2);
    Ok(())
}
