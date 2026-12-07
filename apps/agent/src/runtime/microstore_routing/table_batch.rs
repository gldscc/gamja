//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::table_runtime::TableRuntime;
use contracts::table::*;
use model::{Error, ErrorKind, Result};
use std::{collections::BTreeMap, sync::Arc};

type ShardGetGroup = (Arc<TableRuntime>, Vec<(usize, BatchGetTableKeys)>);
type ShardWriteGroup = (Arc<TableRuntime>, Vec<BatchWriteTableOps>);

impl MicroStoreTableRouter {
    pub(super) fn batch_get_sharded(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let mut by_shard: BTreeMap<u32, ShardGetGroup> = BTreeMap::new();
        for (idx, entry) in req.tables.iter().enumerate() {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = self.resolve_shard_engine(&shard)?;
            by_shard
                .entry(shard.shard_id)
                .or_insert_with(|| (eng, Vec::new()))
                .1
                .push((idx, entry.clone()));
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return eng.batch_get(req);
        }
        let mut ordered: Vec<Option<BatchGetTableItems>> = vec![None; req.tables.len()];
        for (_, (eng, entries)) in by_shard {
            let indices: Vec<usize> = entries.iter().map(|(i, _)| *i).collect();
            let sub_req = BatchGetReq {
                tables: entries.into_iter().map(|(_, t)| t).collect(),
            };
            let sub_resp = eng.batch_get(&sub_req)?;
            if sub_resp.tables.len() != indices.len() {
                return Err(Error::backend_message(
                    "shard batch_get response length mismatch",
                ));
            }
            for (orig_idx, item) in indices.into_iter().zip(sub_resp.tables) {
                ordered[orig_idx] = Some(item);
            }
        }
        Ok(BatchGetResp {
            tables: ordered.into_iter().flatten().collect(),
        })
    }

    pub(super) fn batch_write_sharded(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let mut by_shard: BTreeMap<u32, ShardWriteGroup> = BTreeMap::new();
        for entry in &req.tables {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = self.resolve_shard_engine(&shard)?;
            by_shard
                .entry(shard.shard_id)
                .or_insert_with(|| (eng, Vec::new()))
                .1
                .push(entry.clone());
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return eng.batch_write(req);
        }
        let mut unprocessed = Vec::new();
        for (_, (eng, tables)) in by_shard {
            let sub_resp = eng.batch_write(&BatchWriteReq { tables })?;
            unprocessed.extend(sub_resp.unprocessed);
        }
        Ok(BatchWriteResp { unprocessed })
    }

    pub(super) fn transact_write_sharded(
        &self,
        req: &TransactWriteReq,
    ) -> Result<TransactWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let mut shard_engines: Vec<(u32, Arc<TableRuntime>)> = Vec::with_capacity(req.items.len());
        let mut first_shard: Option<u32> = None;
        let mut multi_shard = false;

        for action in &req.items {
            let shard = self.shard_for_table(action.table_id())?;
            if let Some(first) = first_shard {
                if first != shard.shard_id {
                    multi_shard = true;
                }
            } else {
                first_shard = Some(shard.shard_id);
            }
            let eng = self.resolve_shard_engine(&shard)?;
            shard_engines.push((shard.shard_id, eng));
        }

        if !multi_shard {
            return shard_engines[0].1.transact_write(req);
        }

        // Cross-shard ACID 2PC across local MicroStoreShards.
        let req_hash = hash_transact_write_req(req)?;
        if let Some(token) = req.client_request_token.as_deref()
            && let Some((prev_hash, prev_ts)) = self.cross_shard_tokens.get(token)
        {
            if prev_hash == req_hash {
                return Ok(TransactWriteResp {
                    committed_at_ms: prev_ts,
                });
            }
            return Err(TableConflict::ClientRequestTokenReused.into());
        }

        let tx_id = make_tx_id(req.client_request_token.as_deref(), &req_hash)?;
        let mut prepared: Vec<(Arc<TableRuntime>, PartitionId)> =
            Vec::with_capacity(req.items.len());

        for (idx, (action, (_shard_id, eng))) in req.items.iter().zip(shard_engines).enumerate() {
            let partition_id = PartitionId((idx + 1) as u64);
            let prep_req = PrepareTransactReq {
                tx_id,
                partition_id,
                action: action.clone(),
            };
            match eng.prepare_transact_item(&prep_req) {
                Ok(_) => prepared.push((eng, partition_id)),
                Err(err) => {
                    for (p_eng, p_pid) in prepared {
                        let _ = p_eng.abort_transact(&AbortTransactReq {
                            tx_id,
                            partition_id: p_pid,
                        });
                    }
                    return Err(err);
                }
            }
        }

        for (eng, partition_id) in prepared {
            eng.commit_transact(&CommitTransactReq {
                tx_id,
                partition_id,
            })?;
        }

        let committed_at_ms = model::time::now_ms();
        if let Some(token) = req.client_request_token.as_deref() {
            self.cross_shard_tokens
                .insert(token.to_owned(), (req_hash, committed_at_ms));
        }
        Ok(TransactWriteResp { committed_at_ms })
    }

    pub(super) fn prepare_transact_sharded(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        let shard = self.shard_for_table(req.action.table_id())?;
        let eng = self.resolve_shard_engine(&shard)?;
        let resp = eng.prepare_transact_item(req)?;
        self.tx_shards
            .insert((req.tx_id, req.partition_id), shard.shard_id);
        Ok(resp)
    }

    pub(super) fn commit_transact_sharded(&self, req: &CommitTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        if let Some(shard_id) = self.tx_shards.get(&(req.tx_id, req.partition_id))
            && let Some(eng) = self.engine_by_shard_id(shard_id)?
        {
            let res = eng.commit_transact(req);
            if res.is_ok() {
                self.tx_shards.remove(&(req.tx_id, req.partition_id));
            }
            return res;
        }
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            match eng.commit_transact(req) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn abort_transact_sharded(&self, req: &AbortTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        if let Some(shard_id) = self.tx_shards.get(&(req.tx_id, req.partition_id))
            && let Some(eng) = self.engine_by_shard_id(shard_id)?
        {
            let res = eng.abort_transact(req);
            if res.is_ok() {
                self.tx_shards.remove(&(req.tx_id, req.partition_id));
            }
            return res;
        }
        let shards = self.router.healthy_shards();
        if shards.is_empty() {
            return Err(Error::ResourceExhausted(
                "all local micro-store shards are fenced".into(),
            ));
        }
        for shard in shards {
            let eng = self.resolve_shard_engine(&shard)?;
            eng.abort_transact(req)?;
        }
        Ok(())
    }
}

fn make_tx_id(token: Option<&str>, req_hash: &[u8; 32]) -> Result<TransactId> {
    static TX_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut h = blake3::Hasher::new();
    h.update(b"gamja/microstore/tx/v1");
    if let Some(tok) = token {
        h.update(tok.as_bytes());
    } else {
        let seq = TX_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        h.update(&seq.to_be_bytes());
        h.update(&model::time::now_ms().to_be_bytes());
    }
    h.update(req_hash);
    let digest = h.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest.as_bytes()[..16]);
    if raw == [0u8; 16] {
        raw[0] = 1;
    }
    Ok(TransactId(raw))
}
