#![forbid(unsafe_code)]
//! TableEngine batch upsert, paginated chunk query, and atomic delete operations for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, AutoRagTableTarget, IndexObjectRequest, PlannedChunk, chunk_sort_key,
    object_partition_key,
};
use crate::auto_rag::schema::ResolvedRagTableAttrs;
use contracts::{
    auto_rag::{AutoRagPolicy, DocChunkIndexRecord},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, Item, KeyCondition,
        KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, QueryReq,
        TableId, TableKey, TableName, TableSchema, TransactWriteAction, TransactWriteReq,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl AutoRagIndexer<'_> {
    /// Atomically delete ALL derived chunk items for `(bucket, object_key)` from `target_table`.
    pub fn delete_object_chunks(
        &self,
        policy: &AutoRagPolicy,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<u64> {
        let table_name = TableName::parse(&policy.target_table)?;
        let schema = match self.target.get_table_schema_by_name(&table_name) {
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
        for item in query_object_items(self.target, &schema, &pk)? {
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
            self.target.transact_write(&TransactWriteReq {
                client_request_token: None,
                items: actions,
            })?;
        } else {
            let ops = all_keys.into_iter().map(BatchWriteOp::Delete).collect();
            apply_batch_ops(self.target, schema.id, ops)?;
        }
        Ok(count)
    }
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
    item.insert(
        "chunk_hash".to_owned(),
        AttributeValue::S(chunk.chunk_hash.as_ref().to_owned()),
    );
    item.insert(
        "source_chunk_hash".to_owned(),
        AttributeValue::S(chunk.source_chunk_hash.as_ref().to_owned()),
    );
    item.insert(
        attrs.body_attr.clone(),
        AttributeValue::S(chunk.text.as_ref().to_owned()),
    );
    if let (Some((vec_attr, _)), Some(emb)) = (&attrs.vec_attr_dim, chunk.cached_emb) {
        item.insert(vec_attr.clone(), AttributeValue::V(emb.to_vec()));
    }
    item
}

pub(super) fn build_chunk_write_ops(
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

pub(super) fn query_object_items(
    target: &dyn AutoRagTableTarget,
    schema: &TableSchema,
    pk: &str,
) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut start_key = None;
    loop {
        let resp = target.query(&QueryReq {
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

pub(super) fn apply_batch_ops(
    target: &dyn AutoRagTableTarget,
    table_id: TableId,
    ops: Vec<BatchWriteOp>,
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    for (batch_index, chunk) in ops.chunks(MAX_BATCH_WRITE_ITEMS).enumerate() {
        let resp = target.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id,
                ops: chunk.to_vec(),
            }],
        })?;
        // Do not publish a successful index/delete outcome for a partially applied batch.
        // The worker's existing DLQ handling can replay the event against the actual table state.
        if !resp.unprocessed.is_empty() {
            let unprocessed: usize = resp.unprocessed.iter().map(|table| table.ops.len()).sum();
            return Err(Error::backend_message(format!(
                "auto-rag incomplete batch write: {unprocessed} unprocessed operations in batch {} ({} requested)",
                batch_index + 1,
                chunk.len(),
            )));
        }
    }
    Ok(())
}
