//! Multi-partition fan-out, key-grouped batch dispatch, and deterministic top-K
//! scatter-gather merge for [`PooledTableClient`].

use super::PooledTableClient;
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteResp, BatchWriteTableOps, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectorySnapshot, PartitionId, PartitionRange, QueryReq,
    QueryResp, ScanReq, ScanResp, TableId, TableKey, TablePort, TableSchema, VectorQueryReq,
    VectorQueryResp, VectorSearchHit, VectorSearchPort, is_partition_moved_error,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use model::Result;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
};

fn find_start_partition(partitions: &[PartitionRange], pk: &[u8]) -> usize {
    let idx = partitions.partition_point(|p| p.start_key.as_slice() <= pk);
    if idx > 0 && partitions[idx - 1].contains(pk) {
        idx - 1
    } else {
        0
    }
}

fn canonical_key_bytes(key: &TableKey) -> Vec<u8> {
    key.encode_composite_key()
        .unwrap_or_else(|_| format!("{key:?}").into_bytes())
}

fn merge_vector_query_responses(resps: Vec<VectorQueryResp>, top_k: usize) -> VectorQueryResp {
    let mut probed_lists = 0usize;
    let mut dedup: HashMap<Vec<u8>, VectorSearchHit> = HashMap::new();
    for resp in resps {
        probed_lists = probed_lists.saturating_add(resp.probed_lists);
        for hit in resp.hits {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }
    let mut entries: Vec<(VectorSearchHit, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    VectorQueryResp {
        hits: entries.into_iter().map(|(h, _)| h).collect(),
        probed_lists,
    }
}

impl PooledTableClient {
    fn execute_with_dir_retry<T>(
        &self,
        table_id: TableId,
        op: impl Fn(&PartitionDirectorySnapshot) -> Result<T>,
        fallback: impl Fn() -> Result<T>,
    ) -> Result<T> {
        let Ok(dir) = self.directory_for(table_id) else {
            return fallback();
        };
        match op(&dir) {
            Err(err) if is_partition_moved_error(&err) => {
                self.invalidate_directory(table_id);
                let fresh = self.refresh_directory(table_id)?;
                op(&fresh)
            }
            other => other,
        }
    }

    fn key_from_last_item(
        &self,
        table_id: TableId,
        item: &contracts::table::Item,
    ) -> Option<TableKey> {
        let schema = self.schema_for(table_id).ok()?;
        TableKey::from_item(item, &schema.key_schema).ok()
    }

    pub(super) fn execute_scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.execute_with_dir_retry(
            req.table_id,
            |dir| self.scan_with_dir(req, dir),
            || self.execute_primary_with_retry(req.table_id, |c| c.scan(req)),
        )
    }

    fn scan_with_dir(&self, req: &ScanReq, dir: &PartitionDirectorySnapshot) -> Result<ScanResp> {
        if dir.partitions.len() <= 1 {
            let client = match dir.partitions.first() {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            return client.scan(req);
        }
        let start_idx = match &req.exclusive_start_key {
            Some(k) => find_start_partition(&dir.partitions, &k.encode_partition_key()?),
            None => 0,
        };
        let total_limit = req.limit;
        let mut items = Vec::new();
        let mut scanned_count = 0usize;
        let mut last_key = None;
        let mut sub_req = req.clone();

        for (offset, part) in dir.partitions[start_idx..].iter().enumerate() {
            let remaining = total_limit.saturating_sub(items.len());
            if remaining == 0 {
                break;
            }
            sub_req.limit = remaining;
            if offset > 0 {
                sub_req.exclusive_start_key = None;
            }
            let client = self.client_for_range(part)?;
            let sub = client.scan(&sub_req)?;
            scanned_count = scanned_count.saturating_add(sub.scanned_count);
            items.extend(sub.items);
            if sub.last_evaluated_key.is_some() {
                last_key = sub.last_evaluated_key;
                break;
            }
            if items.len() >= total_limit && start_idx + offset + 1 < dir.partitions.len() {
                last_key = items
                    .last()
                    .and_then(|item| self.key_from_last_item(req.table_id, item));
                break;
            }
        }
        Ok(ScanResp {
            items,
            last_evaluated_key: last_key,
            scanned_count,
        })
    }

    pub(super) fn execute_query(&self, req: &QueryReq) -> Result<QueryResp> {
        let schema = self.schema_for(req.table_id).ok();
        if let Some(ref s) = schema
            && let Some(pk_bytes) = req.extract_base_partition_key_bytes(s)
        {
            return self.execute_for_key(req.table_id, &pk_bytes, |c| c.query(req));
        }
        let is_gsi = schema.as_deref().is_some_and(|s| is_gsi_query(req, s));
        self.execute_with_dir_retry(
            req.table_id,
            |dir| self.query_fanout_with_dir(req, dir, is_gsi),
            || self.execute_primary_with_retry(req.table_id, |c| c.query(req)),
        )
    }

    fn query_fanout_with_dir(
        &self,
        req: &QueryReq,
        dir: &PartitionDirectorySnapshot,
        is_gsi: bool,
    ) -> Result<QueryResp> {
        if dir.partitions.len() <= 1 {
            let client = match dir.partitions.first() {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            return client.query(req);
        }
        let ordered_indices: Vec<usize> = if !is_gsi {
            match (&req.exclusive_start_key, req.scan_index_forward) {
                (Some(k), true) => {
                    let start = find_start_partition(&dir.partitions, &k.encode_partition_key()?);
                    (start..dir.partitions.len()).collect()
                }
                (Some(k), false) => {
                    let start = find_start_partition(&dir.partitions, &k.encode_partition_key()?);
                    (0..=start).rev().collect()
                }
                (None, true) => (0..dir.partitions.len()).collect(),
                (None, false) => (0..dir.partitions.len()).rev().collect(),
            }
        } else {
            (0..dir.partitions.len()).collect()
        };

        let total_limit = req.limit;
        let mut items = Vec::new();
        let mut scanned_count = 0usize;
        let mut last_key = None;
        let mut sub_req = req.clone();

        for (step, &part_idx) in ordered_indices.iter().enumerate() {
            let remaining = total_limit.saturating_sub(items.len());
            if remaining == 0 {
                break;
            }
            sub_req.limit = remaining;
            if step > 0 && !is_gsi {
                sub_req.exclusive_start_key = None;
            }
            let client = self.client_for_range(&dir.partitions[part_idx])?;
            let sub = client.query(&sub_req)?;
            scanned_count = scanned_count.saturating_add(sub.scanned_count);
            items.extend(sub.items);
            if sub.last_evaluated_key.is_some() {
                last_key = sub.last_evaluated_key;
                break;
            }
            if items.len() >= total_limit && step + 1 < ordered_indices.len() && !is_gsi {
                last_key = items
                    .last()
                    .and_then(|item| self.key_from_last_item(req.table_id, item));
                break;
            }
        }
        Ok(QueryResp {
            items,
            last_evaluated_key: last_key,
            scanned_count,
        })
    }

    pub(super) fn execute_batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let mut out_tables = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            if entry.keys.is_empty() {
                out_tables.push(BatchGetTableItems {
                    table_id: entry.table_id,
                    items: Vec::new(),
                    unprocessed_keys: Vec::new(),
                });
                continue;
            }
            out_tables.push(self.batch_get_table(entry, true)?);
        }
        Ok(BatchGetResp { tables: out_tables })
    }

    fn batch_get_table(
        &self,
        entry: &BatchGetTableKeys,
        allow_retry: bool,
    ) -> Result<BatchGetTableItems> {
        let Ok(dir) = self.directory_for(entry.table_id) else {
            let resp = self.primary_client()?.batch_get(&BatchGetReq {
                tables: vec![entry.clone()],
            })?;
            return Ok(merge_batch_get_items(entry.table_id, resp.tables));
        };
        if dir.partitions.len() <= 1 {
            let client = match dir.partitions.first() {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            let single_req = BatchGetReq {
                tables: vec![entry.clone()],
            };
            return match client.batch_get(&single_req) {
                Ok(resp) => Ok(merge_batch_get_items(entry.table_id, resp.tables)),
                Err(err) if allow_retry && is_partition_moved_error(&err) => {
                    self.invalidate_directory(entry.table_id);
                    let _ = self.refresh_directory(entry.table_id)?;
                    self.batch_get_table(entry, false)
                }
                Err(err) => Err(err),
            };
        }

        let mut grouped: BTreeMap<PartitionId, Vec<TableKey>> = BTreeMap::new();
        for key in &entry.keys {
            let pk_bytes = key.encode_partition_key()?;
            let range = dir.locate(&pk_bytes)?;
            grouped.entry(range.id).or_default().push(key.clone());
        }

        let mut merged = BatchGetTableItems {
            table_id: entry.table_id,
            items: Vec::new(),
            unprocessed_keys: Vec::new(),
        };
        for (pid, keys) in grouped {
            let sub_entry = BatchGetTableKeys {
                table_id: entry.table_id,
                keys,
                consistent_read: entry.consistent_read,
                projection_expr: entry.projection_expr.clone(),
                expr_attr_names: entry.expr_attr_names.clone(),
            };
            let client = match dir.partitions.iter().find(|p| p.id == pid) {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            let sub_req = BatchGetReq {
                tables: vec![sub_entry.clone()],
            };
            match client.batch_get(&sub_req) {
                Ok(resp) => {
                    for tbl in resp.tables {
                        merged.items.extend(tbl.items);
                        merged.unprocessed_keys.extend(tbl.unprocessed_keys);
                    }
                }
                Err(err) if allow_retry && is_partition_moved_error(&err) => {
                    self.invalidate_directory(entry.table_id);
                    let _ = self.refresh_directory(entry.table_id)?;
                    let retried = self.batch_get_table(&sub_entry, false)?;
                    merged.items.extend(retried.items);
                    merged.unprocessed_keys.extend(retried.unprocessed_keys);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(merged)
    }

    pub(super) fn execute_batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let mut unprocessed = Vec::new();
        for entry in &req.tables {
            if entry.ops.is_empty() {
                continue;
            }
            let unp_ops = self.batch_write_table(entry, true)?;
            if !unp_ops.is_empty() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: entry.table_id,
                    ops: unp_ops,
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn batch_write_table(
        &self,
        entry: &BatchWriteTableOps,
        allow_retry: bool,
    ) -> Result<Vec<BatchWriteOp>> {
        let Ok(dir) = self.directory_for(entry.table_id) else {
            let resp = self.primary_client()?.batch_write(&BatchWriteReq {
                tables: vec![entry.clone()],
            })?;
            return Ok(collect_unprocessed_ops(resp.unprocessed));
        };
        if dir.partitions.len() <= 1 {
            let client = match dir.partitions.first() {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            let single_req = BatchWriteReq {
                tables: vec![entry.clone()],
            };
            return match client.batch_write(&single_req) {
                Ok(resp) => Ok(collect_unprocessed_ops(resp.unprocessed)),
                Err(err) if allow_retry && is_partition_moved_error(&err) => {
                    self.invalidate_directory(entry.table_id);
                    let _ = self.refresh_directory(entry.table_id)?;
                    self.batch_write_table(entry, false)
                }
                Err(err) => Err(err),
            };
        }

        let has_put = entry
            .ops
            .iter()
            .any(|op| matches!(op, BatchWriteOp::Put(_)));
        let schema = if has_put {
            match self.schema_for(entry.table_id) {
                Ok(s) => Some(s),
                Err(_) => {
                    let resp = self.primary_client()?.batch_write(&BatchWriteReq {
                        tables: vec![entry.clone()],
                    })?;
                    return Ok(collect_unprocessed_ops(resp.unprocessed));
                }
            }
        } else {
            None
        };

        let mut grouped: BTreeMap<PartitionId, Vec<BatchWriteOp>> = BTreeMap::new();
        for op in &entry.ops {
            let pk_bytes = match op {
                BatchWriteOp::Put(item) => {
                    let Some(s) = schema.as_ref() else {
                        return Err(model::Error::NotFound);
                    };
                    TableKey::from_item(item, &s.key_schema)?.encode_partition_key()?
                }
                BatchWriteOp::Delete(key) => key.encode_partition_key()?,
            };
            let range = dir.locate(&pk_bytes)?;
            grouped.entry(range.id).or_default().push(op.clone());
        }

        let mut unprocessed = Vec::new();
        for (pid, ops) in grouped {
            let sub_entry = BatchWriteTableOps {
                table_id: entry.table_id,
                ops,
            };
            let client = match dir.partitions.iter().find(|p| p.id == pid) {
                Some(part) => self.client_for_range(part)?,
                None => self.primary_client()?,
            };
            let sub_req = BatchWriteReq {
                tables: vec![sub_entry.clone()],
            };
            match client.batch_write(&sub_req) {
                Ok(resp) => unprocessed.extend(collect_unprocessed_ops(resp.unprocessed)),
                Err(err) if allow_retry && is_partition_moved_error(&err) => {
                    self.invalidate_directory(entry.table_id);
                    let _ = self.refresh_directory(entry.table_id)?;
                    unprocessed.extend(self.batch_write_table(&sub_entry, false)?);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(unprocessed)
    }

    pub(super) fn execute_vector_query_fanout(
        &self,
        req: &VectorQueryReq,
    ) -> Result<VectorQueryResp> {
        self.execute_with_dir_retry(
            req.table_id,
            |dir| {
                if dir.partitions.len() <= 1 {
                    let client = match dir.partitions.first() {
                        Some(part) => self.client_for_range(part)?,
                        None => self.primary_client()?,
                    };
                    return client.vector_query(req);
                }
                let mut resps = Vec::with_capacity(dir.partitions.len());
                for part in &dir.partitions {
                    let client = self.client_for_range(part)?;
                    resps.push(client.vector_query(req)?);
                }
                Ok(merge_vector_query_responses(resps, req.top_k))
            },
            || self.execute_primary_with_retry(req.table_id, |c| c.vector_query(req)),
        )
    }

    pub(super) fn execute_hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.execute_with_dir_retry(
            req.table_id,
            |dir| {
                if dir.partitions.len() <= 1 {
                    let client = match dir.partitions.first() {
                        Some(part) => self.client_for_range(part)?,
                        None => self.primary_client()?,
                    };
                    return client.hybrid_query(req);
                }
                let mut resps = Vec::with_capacity(dir.partitions.len());
                for part in &dir.partitions {
                    let client = self.client_for_range(part)?;
                    resps.push(client.hybrid_query(req)?);
                }
                Ok(merge_hybrid_responses(resps, req.fusion, req.top_k))
            },
            || self.execute_primary_with_retry(req.table_id, |c| c.hybrid_query(req)),
        )
    }

    pub(super) fn execute_multi_vector_query(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        self.execute_with_dir_retry(
            req.table_id,
            |dir| {
                if dir.partitions.len() <= 1 {
                    let client = match dir.partitions.first() {
                        Some(part) => self.client_for_range(part)?,
                        None => self.primary_client()?,
                    };
                    return client.multi_vector_query(req);
                }
                let mut resps = Vec::with_capacity(dir.partitions.len());
                for part in &dir.partitions {
                    let client = self.client_for_range(part)?;
                    resps.push(client.multi_vector_query(req)?);
                }
                Ok(merge_multivec_responses(resps, req.top_k))
            },
            || self.execute_primary_with_retry(req.table_id, |c| c.multi_vector_query(req)),
        )
    }
}

fn is_gsi_query(req: &QueryReq, schema: &TableSchema) -> bool {
    req.index_name
        .as_deref()
        .is_some_and(|idx| schema.gsis.iter().any(|g| g.name == idx))
}

fn merge_batch_get_items(table_id: TableId, tables: Vec<BatchGetTableItems>) -> BatchGetTableItems {
    let mut items = Vec::new();
    let mut unprocessed_keys = Vec::new();
    for entry in tables {
        items.extend(entry.items);
        unprocessed_keys.extend(entry.unprocessed_keys);
    }
    BatchGetTableItems {
        table_id,
        items,
        unprocessed_keys,
    }
}

fn collect_unprocessed_ops(tables: Vec<BatchWriteTableOps>) -> Vec<BatchWriteOp> {
    tables.into_iter().flat_map(|t| t.ops).collect()
}
