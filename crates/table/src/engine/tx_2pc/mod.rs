//! Two-phase commit (`Prepare` / `Commit` / `Abort`) and single-node `TransactWriteItems`.

mod actions;
#[cfg(test)]
mod tests;

use self::actions::{apply_transact_action_tx, extract_action_key, validate_action_preconditions};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{PreparedTxRecord, decode_lock_holder, encode_lock_holder, hash_opt_item},
        projection::{enforce_split_range_tx, load_row_tx_with_limit},
        store_io::scan_snapshot_prefix,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, PrepareTransactResp,
    TableConflict, TableId, TransactId, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    hash_transact_write_req,
};
use model::{Error, Result};
use std::collections::BTreeSet;

/// Default 2PC prepared-item lock lease TTL (30 seconds).
pub const DEFAULT_2PC_LOCK_TTL_MS: u64 = 30_000;

/// Maximum configurable 2PC prepared-item lock lease TTL (5 minutes).
pub const MAX_2PC_LOCK_TTL_MS: u64 = 300_000;

enum PrepareOutcome {
    Ready(PrepareTransactResp),
    ExpiredAborted,
}

enum CommitOutcome {
    AlreadyCommitted,
    Committed(TableId),
    ExpiredAborted,
}

fn decode_done_marker(done: &[u8]) -> Result<bool> {
    match done {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::corruption("invalid 2pc_done marker")),
    }
}

fn abort_prepared_record_tx(
    tx: &mut TableWriteTx,
    rec_key: &[u8],
    done_key: &[u8],
    lock_key: &[u8],
    expected_lock_holder: &[u8],
) -> Result<()> {
    if tx.value_equals(lock_key, expected_lock_holder)? {
        tx.delete(lock_key)?;
    }
    tx.delete(rec_key)?;
    tx.put(done_key, &[0])
}

/// Enforces that `r_key` has no active 2PC prepare lock held by another transaction at `now_ms`.
///
/// If a lock exists for another `(holder_tx_id, holder_partition_id)`, loads its `PreparedTxRecord`:
/// - If `now_ms >= rec.expires_at_ms` (or the prepared record is missing/already aborted),
///   atomically aborts and reclaims the expired lock inside `tx` by deleting `lock_key`,
///   deleting `rec_key`, and writing `2pc_done = [0]` so any late `Commit` from the dead
///   coordinator fails closed with [`TableConflict::TransactionAborted`].
/// - If the lock is still active (`now_ms < rec.expires_at_ms`), returns
///   [`TableConflict::ItemLocked`].
pub(crate) fn enforce_no_active_2pc_lock(
    tx: &mut TableWriteTx,
    r_key: &[u8],
    current_holder: Option<(TransactId, PartitionId)>,
    now_ms: u64,
) -> Result<()> {
    let lock_key = PreparedTxRecord::global_lock_key(r_key)?;
    let Some((holder_tx_id, holder_partition_id)) = tx.with_value(&lock_key, decode_lock_holder)?
    else {
        return Ok(());
    };
    if current_holder == Some((holder_tx_id, holder_partition_id)) {
        return Ok(());
    }

    let holder_rec_key = PreparedTxRecord::global_record_key(holder_tx_id, holder_partition_id)?;
    let holder_done_key = tx_done_key(holder_tx_id, holder_partition_id)?;
    if tx
        .with_value(&holder_done_key, decode_done_marker)?
        .is_some()
    {
        tx.delete(&lock_key)?;
        tx.delete(&holder_rec_key)?;
        return Ok(());
    }

    match tx.with_value(&holder_rec_key, PreparedTxRecord::decode)? {
        Some(rec) if now_ms < rec.expires_at_ms => Err(TableConflict::ItemLocked.into()),
        Some(_) => {
            tx.delete(&lock_key)?;
            tx.delete(&holder_rec_key)?;
            tx.put(&holder_done_key, &[0])?;
            Ok(())
        }
        None => {
            tx.delete(&lock_key)?;
            tx.put(&holder_done_key, &[0])?;
            Ok(())
        }
    }
}

impl TableEngine {
    /// Sweeps up to `batch_limit` expired 2PC prepared lock records whose lease TTL has elapsed,
    /// aborting them cleanly (`2pc_done = [0]`, removing `rec_key` and `lock_key`) unless already
    /// committed via `2pc_done = [1]`.
    pub fn sweep_expired_2pc_locks_once(&self, batch_limit: usize) -> Result<usize> {
        if batch_limit == 0 {
            return Ok(0);
        }
        let now_ms = (self.now_ms)();
        let prefix = keys::global_meta_key(b"2pc/")?;
        let snap = self.store.snapshot()?;
        let mut expired = Vec::new();
        scan_snapshot_prefix(&snap, &prefix, None, true, |_, raw| {
            let rec = PreparedTxRecord::decode(raw)?;
            if now_ms >= rec.expires_at_ms {
                expired.push((rec.tx_id, rec.partition_id, rec.table_id));
            }
            Ok(expired.len() < batch_limit)
        })?;
        drop(snap);

        let mut swept = 0usize;
        for (tx_id, partition_id, table_id) in expired {
            let rec_key = PreparedTxRecord::global_record_key(tx_id, partition_id)?;
            let done_key = tx_done_key(tx_id, partition_id)?;
            let expected_lock_holder = encode_lock_holder(tx_id, partition_id);
            let ctx = WriteContext {
                table_id,
                kind: WriteOpKind::AbortTransact,
            };
            self.bridge.before_write(&ctx)?;
            let did_sweep = self.execute_write_tx(table_id, &ctx, |tx| {
                let now_ms = (self.now_ms)();
                if let Some(committed) = tx.with_value(&done_key, decode_done_marker)? {
                    if !committed
                        && let Some(rec) = tx.with_value(&rec_key, PreparedTxRecord::decode)?
                    {
                        abort_prepared_record_tx(
                            tx,
                            &rec_key,
                            &done_key,
                            &rec.lock_key,
                            &expected_lock_holder,
                        )?;
                        return Ok(true);
                    }
                    return Ok(false);
                }
                let Some(rec) = tx.with_value(&rec_key, PreparedTxRecord::decode)? else {
                    return Ok(false);
                };
                if now_ms < rec.expires_at_ms {
                    return Ok(false);
                }
                abort_prepared_record_tx(
                    tx,
                    &rec_key,
                    &done_key,
                    &rec.lock_key,
                    &expected_lock_holder,
                )?;
                Ok(true)
            })?;
            if did_sweep {
                self.bridge.after_commit(&ctx, self.store.generation()?)?;
                swept += 1;
            }
        }
        Ok(swept)
    }

    pub(crate) fn transact_write_impl(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        req.validate()?;
        for action in &req.items {
            self.bridge.before_write(&WriteContext {
                table_id: action.table_id(),
                kind: WriteOpKind::TransactWrite,
            })?;
        }

        let token_entry = req
            .client_request_token
            .as_deref()
            .map(|token| -> Result<(Vec<u8>, [u8; 32])> {
                Ok((tx_token_key(token)?, hash_transact_write_req(req)?))
            })
            .transpose()?;
        let primary_tid = req.items[0].table_id();
        let primary_ctx = WriteContext {
            table_id: primary_tid,
            kind: WriteOpKind::TransactWrite,
        };

        let table_ids: Vec<TableId> = req
            .items
            .iter()
            .map(TransactWriteAction::table_id)
            .collect();
        let committed_at_ms =
            self.execute_write_tx_multi(&table_ids, primary_tid, &primary_ctx, |tx| {
                let now_ms = (self.now_ms)();
                if let Some((tk, req_digest)) = &token_entry
                    && let Some(ts) = tx.with_value(tk, |raw| {
                        if raw.len() != 40 {
                            return Err(Error::corruption("invalid client_request_token record"));
                        }
                        if &raw[..32] != req_digest {
                            return Err(TableConflict::ClientRequestTokenReused.into());
                        }
                        model::binary::read_u64_be(&raw[32..40])
                    })?
                {
                    return Ok(ts);
                }

                let mut seen_row_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
                for action in &req.items {
                    let table_id = action.table_id();
                    let schema = self.get_table_schema_for_write(tx, table_id)?;
                    let key = extract_action_key(action, &schema)?;
                    let r_key = keys::row_key(table_id, &key)?;
                    if seen_row_keys.contains(&r_key) {
                        return Err(Error::InvalidArgument(
                            "TransactWriteItems cannot target the same item key twice".into(),
                        ));
                    }
                    enforce_split_range_tx(tx, table_id, &key.pk)?;
                    enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
                    seen_row_keys.insert(r_key);
                    apply_transact_action_tx(
                        tx,
                        &schema,
                        self.default_partition_id,
                        action,
                        now_ms,
                    )?;
                }

                if let Some((tk, req_digest)) = &token_entry {
                    let mut val = Vec::with_capacity(40);
                    val.extend_from_slice(req_digest);
                    val.extend_from_slice(&now_ms.to_be_bytes());
                    tx.put(tk, &val)?;
                }
                Ok(now_ms)
            })?;

        let commit_gen = self.store.generation()?;
        for action in &req.items {
            let tid = action.table_id();
            self.record_write(tid);
            self.bridge.after_commit(
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::TransactWrite,
                },
                commit_gen,
            )?;
        }
        Ok(TransactWriteResp { committed_at_ms })
    }

    pub(crate) fn prepare_transact_item_impl(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        req.validate()?;
        let table_id = req.action.table_id();
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::PrepareTransact,
        };
        self.bridge.before_write(&ctx)?;

        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let outcome = self.execute_write_tx(table_id, &ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some(committed) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Ok(PrepareOutcome::Ready(PrepareTransactResp {
                        prepared: true,
                    }))
                } else {
                    Err(TableConflict::TransactionAborted.into())
                };
            }
            if let Some(existing) = tx.with_value(&rec_key, PreparedTxRecord::decode)? {
                if now_ms >= existing.expires_at_ms {
                    abort_prepared_record_tx(
                        tx,
                        &rec_key,
                        &done_key,
                        &existing.lock_key,
                        &expected_lock_holder,
                    )?;
                    return Ok(PrepareOutcome::ExpiredAborted);
                }
                if existing.action == req.action {
                    return Ok(PrepareOutcome::Ready(PrepareTransactResp {
                        prepared: true,
                    }));
                }
                return Err(TableConflict::TxIdPreparedWithDifferentAction.into());
            }

            let schema = self.get_table_schema_for_write(tx, table_id)?;
            let key = extract_action_key(&req.action, &schema)?;
            enforce_split_range_tx(tx, table_id, &key.pk)?;
            let r_key = keys::row_key(table_id, &key)?;
            enforce_no_active_2pc_lock(tx, &r_key, Some((req.tx_id, req.partition_id)), now_ms)?;
            let lock_key = PreparedTxRecord::global_lock_key(&r_key)?;

            let old_item = load_row_tx_with_limit(tx, table_id, &key, schema.max_item_bytes())?
                .map(|(doc, _)| doc);
            validate_action_preconditions(&req.action, &schema, &key, old_item.as_ref())?;

            let record = PreparedTxRecord {
                tx_id: req.tx_id,
                partition_id: req.partition_id,
                table_id,
                row_key: r_key,
                lock_key: lock_key.clone(),
                action: req.action.clone(),
                expected_old_hash: hash_opt_item(old_item.as_ref())?,
                expires_at_ms: now_ms.saturating_add(self.tx_lock_ttl_ms),
            };
            tx.put(&lock_key, &expected_lock_holder)?;
            tx.put_value_owned(&rec_key, record.encode()?)?;
            Ok(PrepareOutcome::Ready(PrepareTransactResp {
                prepared: true,
            }))
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        match outcome {
            PrepareOutcome::Ready(resp) => Ok(resp),
            PrepareOutcome::ExpiredAborted => Err(TableConflict::TransactionAborted.into()),
        }
    }

    pub(crate) fn commit_transact_impl(&self, req: &CommitTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let snap = self.store.snapshot()?;
        if let Some(done) = snap.get(&done_key)? {
            return if decode_done_marker(&done)? {
                Ok(())
            } else {
                Err(TableConflict::TransactionAborted.into())
            };
        }
        let pre_rec_raw = snap.get(&rec_key)?.ok_or(Error::NotFound)?;
        let pre_rec = PreparedTxRecord::decode(&pre_rec_raw)?;
        drop(snap);

        let write_ctx = WriteContext {
            table_id: pre_rec.table_id,
            kind: WriteOpKind::CommitTransact,
        };
        self.bridge.before_write(&write_ctx)?;

        let outcome = self.execute_write_tx(pre_rec.table_id, &write_ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some(committed) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Ok(CommitOutcome::AlreadyCommitted)
                } else {
                    Err(TableConflict::TransactionAborted.into())
                };
            }
            let rec = tx
                .with_value(&rec_key, PreparedTxRecord::decode)?
                .ok_or(Error::NotFound)?;

            if now_ms >= rec.expires_at_ms {
                abort_prepared_record_tx(
                    tx,
                    &rec_key,
                    &done_key,
                    &rec.lock_key,
                    &expected_lock_holder,
                )?;
                return Ok(CommitOutcome::ExpiredAborted);
            }

            let schema = self.get_table_schema_for_write(tx, rec.table_id)?;
            let key = extract_action_key(&rec.action, &schema)?;
            let cur_old = load_row_tx_with_limit(tx, rec.table_id, &key, schema.max_item_bytes())?
                .map(|(doc, _)| doc);
            if hash_opt_item(cur_old.as_ref())? != rec.expected_old_hash {
                return Err(TableConflict::PreparedItemChanged.into());
            }
            apply_transact_action_tx(tx, &schema, req.partition_id, &rec.action, now_ms)?;
            if tx.value_equals(&rec.lock_key, &expected_lock_holder)? {
                tx.delete(&rec.lock_key)?;
            }
            tx.delete(&rec_key)?;
            tx.put(&done_key, &[1])?;
            Ok(CommitOutcome::Committed(rec.table_id))
        })?;

        match outcome {
            CommitOutcome::AlreadyCommitted => Ok(()),
            CommitOutcome::ExpiredAborted => {
                self.bridge
                    .after_commit(&write_ctx, self.store.generation()?)?;
                Err(TableConflict::TransactionAborted.into())
            }
            CommitOutcome::Committed(tid) => {
                self.record_write(tid);
                self.bridge.after_commit(
                    &WriteContext {
                        table_id: tid,
                        kind: WriteOpKind::CommitTransact,
                    },
                    self.store.generation()?,
                )?;
                Ok(())
            }
        }
    }

    pub(crate) fn abort_transact_impl(&self, req: &AbortTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let snap = self.store.snapshot()?;
        if let Some(done) = snap.get(&done_key)? {
            return if decode_done_marker(&done)? {
                Err(TableConflict::TransactionCommitted.into())
            } else {
                Ok(())
            };
        }
        let table_id = if let Some(raw) = snap.get(&rec_key)? {
            PreparedTxRecord::decode(&raw)?.table_id
        } else {
            TableId(1)
        };
        drop(snap);

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::AbortTransact,
        };
        self.bridge.before_write(&ctx)?;

        let aborted = self.execute_write_tx(table_id, &ctx, |tx| {
            if let Some(committed) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Err(TableConflict::TransactionCommitted.into())
                } else {
                    Ok(false)
                };
            }
            if let Some(rec) = tx.with_value(&rec_key, PreparedTxRecord::decode)? {
                abort_prepared_record_tx(
                    tx,
                    &rec_key,
                    &done_key,
                    &rec.lock_key,
                    &expected_lock_holder,
                )?;
            } else {
                tx.put(&done_key, &[0])?;
            }
            Ok(true)
        })?;
        if aborted {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }
        Ok(())
    }
}

fn tx_token_key(token: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + token.len());
    suffix.extend_from_slice(b"tx_token/");
    suffix.extend_from_slice(token.as_bytes());
    keys::global_meta_key(&suffix)
}

fn tx_done_key(tx_id: TransactId, partition_id: PartitionId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + 16 + 8);
    suffix.extend_from_slice(b"2pc_done/");
    suffix.extend_from_slice(&tx_id.0);
    suffix.extend_from_slice(&partition_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}
