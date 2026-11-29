//! Unit-of-work mutation pipeline for single-item CRUD and bounded batch operations.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::decode_row_from_snapshot,
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_snapshot,
            enforce_split_range_tx, load_row_tx, load_schema_tx, validate_key_against_schema,
        },
    },
    expr::{CompiledCondition, CompiledProjection, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchWriteOp, BatchWriteReq, BatchWriteResp,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PutItemReq, PutItemResp, TableKey,
    UpdateItemReq, UpdateItemResp,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeSet};

impl TableEngine {
    pub(crate) fn put_item_impl(&self, req: &PutItemReq) -> Result<PutItemResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::PutItem,
        };
        self.bridge.before_write(&ctx)?;

        let now_ms = (self.now_ms)();
        let returned = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let schema = load_schema_tx(tx, req.table_id)?;
            enforce_split_range_tx(tx, req.table_id, &key.pk)?;
            let existing = load_row_tx(tx, req.table_id, &key)?;
            let (old_item, old_bytes) = match existing {
                Some((doc, len)) => (Some(doc), len),
                None => (None, 0),
            };
            if let Some(c) = &cond
                && !c.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("conditional put check failed".into()));
            }
            apply_item_transition(
                tx,
                ItemTransition {
                    schema: &schema,
                    partition_id: self.default_partition_id,
                    key: &key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(&req.item),
                    timestamp_ms: now_ms,
                    emit_cdc: true,
                },
            )?;
            compute_put_delete_return(req.return_values, old_item.as_ref(), Some(&req.item))
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(PutItemResp {
            attributes: returned,
        })
    }

    pub(crate) fn get_item_impl(&self, req: &GetItemReq) -> Result<GetItemResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        if req.consistent_read {
            let pk_ord = req.key.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &req.expr_attr_names))
            .transpose()?;

        let snap = self.store.snapshot()?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        let item = match snap.get(&r_key)? {
            Some(raw) => {
                let doc = decode_row_from_snapshot(&snap, &raw)?;
                match &proj {
                    Some(p) => Some(p.apply(&doc)?),
                    None => Some(doc),
                }
            }
            None => None,
        };
        self.record_read(req.table_id);
        Ok(GetItemResp { item })
    }

    pub(crate) fn update_item_impl(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let compiled_update = CompiledUpdate::compile(&req.update)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::UpdateItem,
        };
        self.bridge.before_write(&ctx)?;

        let now_ms = (self.now_ms)();
        let returned = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let schema = load_schema_tx(tx, req.table_id)?;
            enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
            let existing = load_row_tx(tx, req.table_id, &req.key)?;
            let (old_item, old_bytes) = match existing {
                Some((doc, len)) => (Some(doc), len),
                None => (None, 0),
            };
            if let Some(c) = &cond
                && !c.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("conditional update check failed".into()));
            }
            let (new_item, returned) = compiled_update.apply(
                old_item.as_ref(),
                &req.key,
                &schema.key_schema,
                req.return_values,
            )?;
            apply_item_transition(
                tx,
                ItemTransition {
                    schema: &schema,
                    partition_id: self.default_partition_id,
                    key: &req.key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(&new_item),
                    timestamp_ms: now_ms,
                    emit_cdc: true,
                },
            )?;
            Ok(returned)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(UpdateItemResp {
            attributes: returned,
        })
    }

    pub(crate) fn delete_item_impl(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::DeleteItem,
        };
        self.bridge.before_write(&ctx)?;

        let now_ms = (self.now_ms)();
        let returned = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let schema = load_schema_tx(tx, req.table_id)?;
            enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
            let existing = load_row_tx(tx, req.table_id, &req.key)?;
            let (old_item, old_bytes) = match existing {
                Some((doc, len)) => (Some(doc), len),
                None => (None, 0),
            };
            if let Some(c) = &cond
                && !c.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("conditional delete check failed".into()));
            }
            if old_item.is_some() {
                apply_item_transition(
                    tx,
                    ItemTransition {
                        schema: &schema,
                        partition_id: self.default_partition_id,
                        key: &req.key,
                        old_item: old_item.as_ref(),
                        old_logical_bytes: old_bytes,
                        new_item: None,
                        timestamp_ms: now_ms,
                        emit_cdc: true,
                    },
                )?;
            }
            compute_put_delete_return(req.return_values, old_item.as_ref(), None)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(DeleteItemResp {
            attributes: returned,
        })
    }

    pub(crate) fn batch_get_impl(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        for entry in &req.tables {
            if entry.consistent_read {
                self.bridge.read_fence(entry.table_id, None)?;
            }
        }
        let snap = self.store.snapshot()?;
        let mut tables_out = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            let schema = self.get_table_schema(entry.table_id)?;
            let proj = entry
                .projection_expr
                .as_deref()
                .map(|p| CompiledProjection::compile(p, &entry.expr_attr_names))
                .transpose()?;
            let mut items = Vec::new();
            for key in &entry.keys {
                validate_key_against_schema(key, &schema.key_schema)?;
                enforce_split_range_snapshot(&snap, entry.table_id, &key.pk)?;
                let r_key = keys::row_key(entry.table_id, key)?;
                if let Some(raw) = snap.get(&r_key)? {
                    let doc = decode_row_from_snapshot(&snap, &raw)?;
                    let projected = match &proj {
                        Some(p) => p.apply(&doc)?,
                        None => doc,
                    };
                    items.push(projected);
                }
            }
            self.record_read(entry.table_id);
            tables_out.push(BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables: tables_out })
    }

    pub(crate) fn batch_write_impl(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate()?;
        for table_ops in &req.tables {
            let ctx = WriteContext {
                table_id: table_ops.table_id,
                kind: WriteOpKind::BatchWrite,
            };
            self.bridge.before_write(&ctx)?;
        }

        let now_ms = (self.now_ms)();
        let primary_tid = req.tables[0].table_id;
        let primary_ctx = WriteContext {
            table_id: primary_tid,
            kind: WriteOpKind::BatchWrite,
        };
        self.execute_write_tx(primary_tid, &primary_ctx, |tx| {
            let mut seen_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
            for table_ops in &req.tables {
                let schema = load_schema_tx(tx, table_ops.table_id)?;
                for op in &table_ops.ops {
                    let key = match op {
                        BatchWriteOp::Put(item) => {
                            Cow::Owned(TableKey::from_item(item, &schema.key_schema)?)
                        }
                        BatchWriteOp::Delete(key) => {
                            validate_key_against_schema(key, &schema.key_schema)?;
                            Cow::Borrowed(key)
                        }
                    };
                    let r_key = keys::row_key(table_ops.table_id, &key)?;
                    if !seen_keys.insert(r_key) {
                        return Err(Error::InvalidArgument(
                            "duplicate key in single BatchWrite request",
                        ));
                    }
                    enforce_split_range_tx(tx, table_ops.table_id, &key.pk)?;
                    let existing = load_row_tx(tx, table_ops.table_id, &key)?;
                    let (old_item, old_bytes) = match existing {
                        Some((doc, len)) => (Some(doc), len),
                        None => (None, 0),
                    };
                    match op {
                        BatchWriteOp::Put(item) => {
                            apply_item_transition(
                                tx,
                                ItemTransition {
                                    schema: &schema,
                                    partition_id: self.default_partition_id,
                                    key: &key,
                                    old_item: old_item.as_ref(),
                                    old_logical_bytes: old_bytes,
                                    new_item: Some(item),
                                    timestamp_ms: now_ms,
                                    emit_cdc: true,
                                },
                            )?;
                        }
                        BatchWriteOp::Delete(_) => {
                            if old_item.is_some() {
                                apply_item_transition(
                                    tx,
                                    ItemTransition {
                                        schema: &schema,
                                        partition_id: self.default_partition_id,
                                        key: &key,
                                        old_item: old_item.as_ref(),
                                        old_logical_bytes: old_bytes,
                                        new_item: None,
                                        timestamp_ms: now_ms,
                                        emit_cdc: true,
                                    },
                                )?;
                            }
                        }
                    }
                }
            }
            Ok(())
        })?;

        let commit_gen = self.store.generation()?;
        for table_ops in &req.tables {
            self.record_write(table_ops.table_id);
            self.bridge.after_commit(
                &WriteContext {
                    table_id: table_ops.table_id,
                    kind: WriteOpKind::BatchWrite,
                },
                commit_gen,
            )?;
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }
}
