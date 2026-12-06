//! Parallel key-grouped `BatchGet` and `BatchWrite` fan-out across partitions for
//! [`PooledTableClient`], preserving deterministic merge order, `unprocessed_keys` /
//! `unprocessed` aggregation, and 1-hop stale-directory retry semantics.

use super::dispatch_fanout;
use crate::client::{TableClient, table_pooled::PooledTableClient};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteResp, BatchWriteTableOps, PartitionDirectorySnapshot, PartitionId, TableId, TableKey,
    TablePort, is_partition_moved_error,
};
use model::Result;
use std::{collections::BTreeMap, sync::Arc};

fn group_and_resolve<V: Clone, Req>(
    client: &PooledTableClient,
    dir: &PartitionDirectorySnapshot,
    items: &[V],
    encode_pk: impl Fn(&V) -> Result<Vec<u8>>,
    build_req: impl Fn(Vec<V>) -> Req,
) -> Result<Vec<(Arc<TableClient>, Req)>> {
    let mut grouped: BTreeMap<PartitionId, Vec<V>> = BTreeMap::new();
    for item in items {
        let range = dir.locate(&encode_pk(item)?)?;
        grouped.entry(range.id).or_default().push(item.clone());
    }
    grouped
        .into_iter()
        .map(|(pid, values)| Ok((client.client_for_partition_id(dir, pid)?, build_req(values))))
        .collect()
}

fn empty_batch_get(table_id: TableId) -> BatchGetTableItems {
    BatchGetTableItems {
        table_id,
        items: Vec::new(),
        unprocessed_keys: Vec::new(),
    }
}

fn extend_batch_get(dst: &mut BatchGetTableItems, tables: Vec<BatchGetTableItems>) {
    for entry in tables {
        dst.items.extend(entry.items);
        dst.unprocessed_keys.extend(entry.unprocessed_keys);
    }
}

fn collect_unprocessed_ops(tables: Vec<BatchWriteTableOps>) -> Vec<BatchWriteOp> {
    tables.into_iter().flat_map(|t| t.ops).collect()
}

impl PooledTableClient {
    fn execute_batch_jobs<Req, Resp, F>(
        &self,
        table_id: TableId,
        jobs: Vec<(Arc<TableClient>, Req)>,
        allow_retry: bool,
        rpc: F,
    ) -> Result<Vec<(Req, Result<Resp>)>>
    where
        Req: Send + 'static,
        Resp: Send + 'static,
        F: Fn(&TableClient, &Req) -> Result<Resp> + Send + Sync + 'static,
    {
        let mut outcomes = dispatch_fanout(jobs, move |(client, req)| {
            let res = rpc(&client, &req);
            (req, res)
        })?;
        let mut moved = 0usize;
        let mut first_moved_idx = None;
        for idx in 0..outcomes.len() {
            match &outcomes[idx].1 {
                Ok(_) => {}
                Err(err) if allow_retry && is_partition_moved_error(err) => {
                    moved += 1;
                    first_moved_idx.get_or_insert(idx);
                }
                Err(_) => {
                    return outcomes.swap_remove(idx).1.map(|_| Vec::new());
                }
            }
        }
        if moved == outcomes.len()
            && let Some(idx) = first_moved_idx
        {
            return outcomes.swap_remove(idx).1.map(|_| Vec::new());
        }
        if moved > 0 {
            let _ = self.refresh_directory(table_id)?;
        }
        Ok(outcomes)
    }

    pub(in crate::client::table_pooled) fn execute_batch_get(
        &self,
        req: &BatchGetReq,
    ) -> Result<BatchGetResp> {
        let mut tables = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            tables.push(if entry.keys.is_empty() {
                empty_batch_get(entry.table_id)
            } else {
                self.batch_get_table(entry, Self::MAX_MOVED_RETRIES)?
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_get_table(
        &self,
        entry: &BatchGetTableKeys,
        max_retries: usize,
    ) -> Result<BatchGetTableItems> {
        let mk_req = |keys| BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: entry.table_id,
                keys,
                consistent_read: entry.consistent_read,
                projection_expr: entry.projection_expr.clone(),
                expr_attr_names: entry.expr_attr_names.clone(),
            }],
        };
        let Some(dir) = self.directory_for(entry.table_id).ok() else {
            let mut merged = empty_batch_get(entry.table_id);
            let resp = self
                .primary_client()?
                .batch_get(&mk_req(entry.keys.clone()))?;
            extend_batch_get(&mut merged, resp.tables);
            return Ok(merged);
        };
        let outcomes = Self::with_partition_moved_retry(
            max_retries,
            dir,
            || self.refresh_directory(entry.table_id),
            |dir, attempt| {
                let jobs = if dir.partitions.len() <= 1 {
                    vec![(
                        self.single_partition_client(dir)?,
                        mk_req(entry.keys.clone()),
                    )]
                } else {
                    group_and_resolve(
                        self,
                        dir,
                        &entry.keys,
                        TableKey::encode_partition_key,
                        mk_req,
                    )?
                };
                self.execute_batch_jobs(entry.table_id, jobs, attempt < max_retries, |c, r| {
                    c.batch_get(r)
                })
            },
        )?;
        let mut merged = empty_batch_get(entry.table_id);
        for (sub_req, res) in outcomes {
            if let Ok(resp) = res {
                extend_batch_get(&mut merged, resp.tables);
            } else {
                for sub in sub_req.tables {
                    extend_batch_get(&mut merged, vec![self.batch_get_table(&sub, 0)?]);
                }
            }
        }
        Ok(merged)
    }

    pub(in crate::client::table_pooled) fn execute_batch_write(
        &self,
        req: &BatchWriteReq,
    ) -> Result<BatchWriteResp> {
        let mut unprocessed = Vec::new();
        for entry in req.tables.iter().filter(|e| !e.ops.is_empty()) {
            let ops = self.batch_write_table(entry, Self::MAX_MOVED_RETRIES)?;
            if !ops.is_empty() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: entry.table_id,
                    ops,
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn batch_write_table(
        &self,
        entry: &BatchWriteTableOps,
        max_retries: usize,
    ) -> Result<Vec<BatchWriteOp>> {
        let mk_req = |ops| BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: entry.table_id,
                ops,
            }],
        };
        let fallback = || {
            let resp = self
                .primary_client()?
                .batch_write(&mk_req(entry.ops.clone()))?;
            Ok(collect_unprocessed_ops(resp.unprocessed))
        };
        let Some(dir) = self.directory_for(entry.table_id).ok() else {
            return fallback();
        };
        let schema = if dir.partitions.len() > 1
            && entry.ops.iter().any(|o| matches!(o, BatchWriteOp::Put(_)))
        {
            let Ok(s) = self.schema_for(entry.table_id) else {
                return fallback();
            };
            Some(s)
        } else {
            None
        };
        let outcomes = Self::with_partition_moved_retry(
            max_retries,
            dir,
            || self.refresh_directory(entry.table_id),
            |dir, attempt| {
                let jobs = if dir.partitions.len() <= 1 {
                    vec![(
                        self.single_partition_client(dir)?,
                        mk_req(entry.ops.clone()),
                    )]
                } else {
                    group_and_resolve(
                        self,
                        dir,
                        &entry.ops,
                        |op| match op {
                            BatchWriteOp::Put(item) => {
                                let s = schema.as_ref().ok_or(model::Error::NotFound)?;
                                TableKey::from_item(item, &s.key_schema)?.encode_partition_key()
                            }
                            BatchWriteOp::Delete(key) => key.encode_partition_key(),
                        },
                        mk_req,
                    )?
                };
                self.execute_batch_jobs(entry.table_id, jobs, attempt < max_retries, |c, r| {
                    c.batch_write(r)
                })
            },
        )?;
        let mut unprocessed = Vec::new();
        for (sub_req, res) in outcomes {
            if let Ok(resp) = res {
                unprocessed.extend(collect_unprocessed_ops(resp.unprocessed));
            } else {
                for sub in sub_req.tables {
                    unprocessed.extend(self.batch_write_table(&sub, 0)?);
                }
            }
        }
        Ok(unprocessed)
    }
}
