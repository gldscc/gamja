//! Two-phase commit (`Prepare` / `Commit` / `Abort`) and single-node `TransactWriteItems`.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{PreparedTxRecord, corrupt, hash_opt_item},
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_tx, load_row_tx,
            load_schema_tx, validate_key_against_schema,
        },
        write_tx::TableWriteTx,
    },
    expr::{CompiledCondition, CompiledUpdate},
    keys,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, PrepareTransactResp,
    ReturnValues, TableId, TableKey, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TransactWriteResp,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeSet};

impl TableEngine {
    pub(crate) fn transact_write_impl(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        req.validate()?;
        for action in &req.items {
            self.bridge.before_write(&WriteContext {
                table_id: action.table_id(),
                kind: WriteOpKind::TransactWrite,
            })?;
        }

        let req_digest =
            blake3::hash(&serde_json::to_vec(req).map_err(|e| Error::Corruption(e.to_string()))?);
        let token_key = req
            .client_request_token
            .as_deref()
            .map(tx_token_key)
            .transpose()?;
        let now_ms = (self.now_ms)();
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
                if let Some(tk) = &token_key
                    && let Some(ts) = tx.with_value(tk, |raw| {
                        if raw.len() != 40 {
                            return Err(corrupt("invalid client_request_token record"));
                        }
                        if &raw[..32] != req_digest.as_bytes() {
                            return Err(Error::Conflict(
                                "client_request_token reused with different transaction payload"
                                    .into(),
                            ));
                        }
                        model::binary::read_u64_be(&raw[32..40])
                    })?
                {
                    return Ok(ts);
                }

                let mut seen_row_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
                for action in &req.items {
                    let table_id = action.table_id();
                    let schema = load_schema_tx(tx, table_id)?;
                    let key = extract_action_key(action, &schema)?;
                    let r_key = keys::row_key(table_id, &key)?;
                    if !seen_row_keys.insert(r_key) {
                        return Err(Error::InvalidArgument(
                            "TransactWriteItems cannot target the same item key twice",
                        ));
                    }
                    apply_transact_action_tx(
                        tx,
                        &schema,
                        self.default_partition_id,
                        action,
                        now_ms,
                    )?;
                }

                if let Some(tk) = &token_key {
                    let mut val = Vec::with_capacity(40);
                    val.extend_from_slice(req_digest.as_bytes());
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

        self.execute_write_tx(table_id, &ctx, |tx| {
            if let Some(resp) = tx.with_value(&done_key, |done| match done {
                [1] => Ok(PrepareTransactResp { prepared: true }),
                [0] => Err(Error::Conflict("transaction already aborted".into())),
                _ => Err(corrupt("invalid 2pc_done marker")),
            })? {
                return Ok(resp);
            }
            if let Some(existing) = tx.with_value(&rec_key, PreparedTxRecord::decode)? {
                if existing.action == req.action {
                    return Ok(PrepareTransactResp { prepared: true });
                }
                return Err(Error::Conflict(
                    "tx_id already prepared with different action".into(),
                ));
            }

            let schema = load_schema_tx(tx, table_id)?;
            let key = extract_action_key(&req.action, &schema)?;
            enforce_split_range_tx(tx, table_id, &key.pk)?;
            let r_key = keys::row_key(table_id, &key)?;
            let lock_key = PreparedTxRecord::global_lock_key(&r_key)?;
            if tx
                .with_value(&lock_key, |holder| Ok(holder != req.tx_id.0))?
                .unwrap_or(false)
            {
                return Err(Error::Conflict(
                    "item locked by an in-flight prepared transaction".into(),
                ));
            }

            let old_item = load_row_tx(tx, table_id, &key)?.map(|(doc, _)| doc);
            validate_action_preconditions(&req.action, &schema, &key, old_item.as_ref())?;

            let record = PreparedTxRecord {
                tx_id: req.tx_id,
                partition_id: req.partition_id,
                table_id,
                row_key: r_key,
                lock_key: lock_key.clone(),
                action: req.action.clone(),
                expected_old_hash: hash_opt_item(old_item.as_ref())?,
            };
            tx.put(&lock_key, &req.tx_id.0)?;
            tx.put_value_owned(&rec_key, record.encode()?)?;
            Ok(PrepareTransactResp { prepared: true })
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(PrepareTransactResp { prepared: true })
    }

    pub(crate) fn commit_transact_impl(&self, req: &CommitTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let now_ms = (self.now_ms)();

        let snap = self.store.snapshot()?;
        if let Some(done) = snap.get(&done_key)? {
            return match done.as_ref() {
                [1] => Ok(()),
                [0] => Err(Error::Conflict("transaction already aborted".into())),
                _ => Err(corrupt("invalid 2pc_done marker")),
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

        let committed_table = self.execute_write_tx(pre_rec.table_id, &write_ctx, |tx| {
            if let Some(()) = tx.with_value(&done_key, |done| match done {
                [1] => Ok(()),
                [0] => Err(Error::Conflict("transaction already aborted".into())),
                _ => Err(corrupt("invalid 2pc_done marker")),
            })? {
                return Ok(None);
            }
            let rec = tx
                .with_value(&rec_key, PreparedTxRecord::decode)?
                .ok_or(Error::NotFound)?;

            let schema = load_schema_tx(tx, rec.table_id)?;
            let key = extract_action_key(&rec.action, &schema)?;
            let cur_old = load_row_tx(tx, rec.table_id, &key)?.map(|(doc, _)| doc);
            if hash_opt_item(cur_old.as_ref())? != rec.expected_old_hash {
                return Err(Error::Conflict(
                    "prepared item changed before 2PC commit".into(),
                ));
            }
            apply_transact_action_tx(tx, &schema, req.partition_id, &rec.action, now_ms)?;
            if tx.value_equals(&rec.lock_key, &req.tx_id.0)? {
                tx.delete(&rec.lock_key)?;
            }
            tx.delete(&rec_key)?;
            tx.put(&done_key, &[1])?;
            Ok(Some(rec.table_id))
        })?;

        if let Some(tid) = committed_table {
            self.record_write(tid);
            self.bridge.after_commit(
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::CommitTransact,
                },
                self.store.generation()?,
            )?;
        }
        Ok(())
    }

    pub(crate) fn abort_transact_impl(&self, req: &AbortTransactReq) -> Result<()> {
        req.tx_id.validate()?;
        req.partition_id.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;

        let snap = self.store.snapshot()?;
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
            if let Some(()) = tx.with_value(&done_key, |done| match done {
                [0] => Ok(()),
                [1] => Err(Error::Conflict("transaction already committed".into())),
                _ => Err(corrupt("invalid 2pc_done marker")),
            })? {
                return Ok(false);
            }
            if let Some(rec) = tx.with_value(&rec_key, PreparedTxRecord::decode)? {
                if tx.value_equals(&rec.lock_key, &req.tx_id.0)? {
                    tx.delete(&rec.lock_key)?;
                }
                tx.delete(&rec_key)?;
            }
            tx.put(&done_key, &[0])?;
            Ok(true)
        })?;
        if aborted {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }
        Ok(())
    }
}

fn extract_action_key<'a>(
    action: &'a TransactWriteAction,
    schema: &TableSchema,
) -> Result<Cow<'a, TableKey>> {
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_against_schema(key, &schema.key_schema)?;
            Ok(Cow::Borrowed(key))
        }
        TransactWriteAction::Put { item, .. } => {
            Ok(Cow::Owned(TableKey::from_item(item, &schema.key_schema)?))
        }
    }
}

fn validate_action_preconditions(
    action: &TransactWriteAction,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&contracts::table::Item>,
) -> Result<()> {
    match action {
        TransactWriteAction::ConditionCheck { condition, .. } => {
            if !CompiledCondition::compile(condition)?.eval_opt(old_item)? {
                return Err(Error::Conflict("transaction ConditionCheck failed".into()));
            }
        }
        TransactWriteAction::Put {
            item, condition, ..
        } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item)?
            {
                return Err(Error::Conflict("transaction Put condition failed".into()));
            }
            for vidx in &schema.vector_indexes {
                if let Some(val) = item.get(&vidx.vector_attr) {
                    match val {
                        contracts::table::AttributeValue::V(v)
                            if v.len() == vidx.dimension as usize => {}
                        _ => {
                            return Err(Error::InvalidArgument(
                                "vector attribute invalid or dimension mismatch",
                            ));
                        }
                    }
                }
            }
        }
        TransactWriteAction::Update {
            update, condition, ..
        } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item)?
            {
                return Err(Error::Conflict(
                    "transaction Update condition failed".into(),
                ));
            }
            let _ = CompiledUpdate::compile(update)?.apply(
                old_item,
                key,
                &schema.key_schema,
                ReturnValues::None,
            )?;
        }
        TransactWriteAction::Delete { condition, .. } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item)?
            {
                return Err(Error::Conflict(
                    "transaction Delete condition failed".into(),
                ));
            }
        }
    }
    Ok(())
}

fn apply_transact_action_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    partition_id: PartitionId,
    action: &TransactWriteAction,
    now_ms: u64,
) -> Result<()> {
    let key = extract_action_key(action, schema)?;
    enforce_split_range_tx(tx, schema.id, &key.pk)?;
    let existing = load_row_tx(tx, schema.id, &key)?;
    let (old_item, old_bytes) = match existing {
        Some((doc, len)) => (Some(doc), len),
        None => (None, 0),
    };
    match action {
        TransactWriteAction::ConditionCheck { condition, .. } => {
            if !CompiledCondition::compile(condition)?.eval_opt(old_item.as_ref())? {
                return Err(Error::Conflict("transaction ConditionCheck failed".into()));
            }
            Ok(())
        }
        TransactWriteAction::Put {
            item, condition, ..
        } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("transaction Put condition failed".into()));
            }
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id,
                    key: &key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(item),
                    timestamp_ms: now_ms,
                    emit_cdc: true,
                },
            )
        }
        TransactWriteAction::Update {
            update, condition, ..
        } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict(
                    "transaction Update condition failed".into(),
                ));
            }
            let (new_item, _) = CompiledUpdate::compile(update)?.apply(
                old_item.as_ref(),
                &key,
                &schema.key_schema,
                ReturnValues::None,
            )?;
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id,
                    key: &key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(&new_item),
                    timestamp_ms: now_ms,
                    emit_cdc: true,
                },
            )
        }
        TransactWriteAction::Delete { condition, .. } => {
            if let Some(c) = condition
                && !CompiledCondition::compile(c)?.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict(
                    "transaction Delete condition failed".into(),
                ));
            }
            if old_item.is_some() {
                apply_item_transition(
                    tx,
                    ItemTransition {
                        schema,
                        partition_id,
                        key: &key,
                        old_item: old_item.as_ref(),
                        old_logical_bytes: old_bytes,
                        new_item: None,
                        timestamp_ms: now_ms,
                        emit_cdc: true,
                    },
                )?;
            }
            Ok(())
        }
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
