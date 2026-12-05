//! Unit-of-work mutation pipeline for single-item CRUD and bounded batch operations.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::decode_row_from_snapshot,
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_snapshot,
            enforce_split_range_tx, load_row_tx, validate_key_against_schema,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, combiner::CombinableOpResult},
    },
    expr::{CompiledCondition, CompiledProjection, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteResp, ConditionCheck, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item,
    KeySchema, PutItemReq, PutItemResp, TableConflict, TableId, TableKey, TableSchema,
    UpdateItemReq, UpdateItemResp,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeSet, sync::Arc};
use volume::Snapshot;

pub(crate) struct PreparedPut<'a> {
    pub schema: Arc<TableSchema>,
    pub key: TableKey,
    pub cond: Option<CompiledCondition<'a>>,
}

pub(crate) struct PreparedUpdate<'a> {
    pub schema: Arc<TableSchema>,
    pub compiled_update: CompiledUpdate<'a>,
    pub cond: Option<CompiledCondition<'a>>,
}

pub(crate) struct PreparedDelete<'a> {
    pub schema: Arc<TableSchema>,
    pub cond: Option<CompiledCondition<'a>>,
}

fn load_existing_row(
    tx: &TableWriteTx,
    table_id: TableId,
    key: &TableKey,
) -> Result<(Option<Item>, usize)> {
    Ok(match load_row_tx(tx, table_id, key)? {
        Some((doc, len)) => (Some(doc), len),
        None => (None, 0),
    })
}

pub(crate) fn check_condition(
    cond: Option<&CompiledCondition<'_>>,
    old_item: Option<&Item>,
    check: ConditionCheck,
) -> Result<()> {
    let Some(c) = cond else {
        return Ok(());
    };
    if !c.eval_opt(old_item)? {
        return Err(TableConflict::Condition(check).into());
    }
    Ok(())
}

fn load_projected_row(
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
    proj: Option<&CompiledProjection>,
) -> Result<Option<Item>> {
    let r_key = keys::row_key(table_id, key)?;
    let Some(raw) = snap.get(&r_key)? else {
        return Ok(None);
    };
    let doc = decode_row_from_snapshot(snap, &raw)?;
    match proj {
        Some(p) => Ok(Some(p.apply(&doc)?)),
        None => Ok(Some(doc)),
    }
}

fn resolve_batch_op<'a>(
    op: &'a BatchWriteOp,
    key_schema: &KeySchema,
) -> Result<(Cow<'a, TableKey>, Option<&'a Item>)> {
    match op {
        BatchWriteOp::Put(item) => Ok((
            Cow::Owned(TableKey::from_item(item, key_schema)?),
            Some(item),
        )),
        BatchWriteOp::Delete(key) => {
            validate_key_against_schema(key, key_schema)?;
            Ok((Cow::Borrowed(key), None))
        }
    }
}

impl TableEngine {
    pub(crate) fn prepare_get_item(&self, req: &GetItemReq) -> Result<Option<CompiledProjection>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        if req.consistent_read {
            let pk_ord = req.key.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        req.projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &req.expr_attr_names))
            .transpose()
    }

    pub(crate) fn prepare_put_item<'a>(&self, req: &'a PutItemReq) -> Result<PreparedPut<'a>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        validate_key_against_schema(&key, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;
        Ok(PreparedPut { schema, key, cond })
    }

    pub(crate) fn prepare_update_item<'a>(
        &self,
        req: &'a UpdateItemReq,
    ) -> Result<PreparedUpdate<'a>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let compiled_update = CompiledUpdate::compile(&req.update)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;
        Ok(PreparedUpdate {
            schema,
            compiled_update,
            cond,
        })
    }

    pub(crate) fn prepare_delete_item<'a>(
        &self,
        req: &'a DeleteItemReq,
    ) -> Result<PreparedDelete<'a>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;
        Ok(PreparedDelete { schema, cond })
    }

    pub(crate) fn put_item_impl(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let PreparedPut { key, cond, .. } = self.prepare_put_item(req)?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::PutItem,
        };
        self.bridge.before_write(&ctx)?;

        let returned = self.execute_write_tx_combinable(
            req.table_id,
            &ctx,
            |tx| self.apply_put_item_tx(tx, req, &key, cond.as_ref()),
            || {
                let owned_req = req.clone();
                let owned_key = key.clone();
                Box::new(move |eng, tx| {
                    let owned_cond = owned_req
                        .condition
                        .as_ref()
                        .map(CompiledCondition::compile)
                        .transpose()?;
                    eng.apply_put_item_tx(tx, &owned_req, &owned_key, owned_cond.as_ref())
                        .map(CombinableOpResult::Attributes)
                })
            },
            CombinableOpResult::into_attributes,
        )?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(PutItemResp {
            attributes: returned,
        })
    }

    fn apply_put_item_tx(
        &self,
        tx: &mut TableWriteTx,
        req: &PutItemReq,
        key: &TableKey,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.get_table_schema_for_write(tx, req.table_id)?;
        enforce_split_range_tx(tx, req.table_id, &key.pk)?;
        let r_key = keys::row_key(req.table_id, key)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        let (old_item, old_bytes) = load_existing_row(tx, req.table_id, key)?;
        check_condition(cond, old_item.as_ref(), ConditionCheck::Put)?;
        apply_item_transition(
            tx,
            ItemTransition {
                schema: &schema,
                partition_id: self.default_partition_id,
                key,
                old_item: old_item.as_ref(),
                old_logical_bytes: old_bytes,
                new_item: Some(&req.item),
                timestamp_ms: now_ms,
                emit_cdc: true,
            },
        )?;
        compute_put_delete_return(req.return_values, old_item.as_ref(), Some(&req.item))
    }

    pub(crate) fn get_item_impl(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let proj = self.prepare_get_item(req)?;

        let snap = self.store.snapshot()?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        let item = load_projected_row(&snap, req.table_id, &req.key, proj.as_ref())?;
        self.record_read(req.table_id);
        Ok(GetItemResp { item })
    }

    pub(crate) fn update_item_impl(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let PreparedUpdate {
            compiled_update,
            cond,
            ..
        } = self.prepare_update_item(req)?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::UpdateItem,
        };
        self.bridge.before_write(&ctx)?;

        let returned = self.execute_write_tx_combinable(
            req.table_id,
            &ctx,
            |tx| self.apply_update_item_tx(tx, req, &compiled_update, cond.as_ref()),
            || {
                let owned_req = req.clone();
                Box::new(move |eng, tx| {
                    let owned_update = CompiledUpdate::compile(&owned_req.update)?;
                    let owned_cond = owned_req
                        .condition
                        .as_ref()
                        .map(CompiledCondition::compile)
                        .transpose()?;
                    eng.apply_update_item_tx(tx, &owned_req, &owned_update, owned_cond.as_ref())
                        .map(CombinableOpResult::Attributes)
                })
            },
            CombinableOpResult::into_attributes,
        )?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(UpdateItemResp {
            attributes: returned,
        })
    }

    fn apply_update_item_tx(
        &self,
        tx: &mut TableWriteTx,
        req: &UpdateItemReq,
        compiled_update: &CompiledUpdate<'_>,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.get_table_schema_for_write(tx, req.table_id)?;
        enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        let (old_item, old_bytes) = load_existing_row(tx, req.table_id, &req.key)?;
        check_condition(cond, old_item.as_ref(), ConditionCheck::Update)?;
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
    }

    pub(crate) fn delete_item_impl(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let PreparedDelete { cond, .. } = self.prepare_delete_item(req)?;

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::DeleteItem,
        };
        self.bridge.before_write(&ctx)?;

        let returned = self.execute_write_tx_combinable(
            req.table_id,
            &ctx,
            |tx| self.apply_delete_item_tx(tx, req, cond.as_ref()),
            || {
                let owned_req = req.clone();
                Box::new(move |eng, tx| {
                    let owned_cond = owned_req
                        .condition
                        .as_ref()
                        .map(CompiledCondition::compile)
                        .transpose()?;
                    eng.apply_delete_item_tx(tx, &owned_req, owned_cond.as_ref())
                        .map(CombinableOpResult::Attributes)
                })
            },
            CombinableOpResult::into_attributes,
        )?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(req.table_id);
        Ok(DeleteItemResp {
            attributes: returned,
        })
    }

    fn apply_delete_item_tx(
        &self,
        tx: &mut TableWriteTx,
        req: &DeleteItemReq,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.get_table_schema_for_write(tx, req.table_id)?;
        enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        let (old_item, old_bytes) = load_existing_row(tx, req.table_id, &req.key)?;
        check_condition(cond, old_item.as_ref(), ConditionCheck::Delete)?;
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
            tables_out.push(self.load_batch_get_table(&snap, entry)?);
        }
        Ok(BatchGetResp { tables: tables_out })
    }

    fn load_batch_get_table(
        &self,
        snap: &Snapshot,
        entry: &BatchGetTableKeys,
    ) -> Result<BatchGetTableItems> {
        let schema = self.get_table_schema(entry.table_id)?;
        let proj = entry
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &entry.expr_attr_names))
            .transpose()?;
        let mut items = Vec::new();
        for key in &entry.keys {
            validate_key_against_schema(key, &schema.key_schema)?;
            enforce_split_range_snapshot(snap, entry.table_id, &key.pk)?;
            if let Some(projected) = load_projected_row(snap, entry.table_id, key, proj.as_ref())? {
                items.push(projected);
            }
        }
        self.record_read(entry.table_id);
        Ok(BatchGetTableItems {
            table_id: entry.table_id,
            items,
            unprocessed_keys: Vec::new(),
        })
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

        let primary_tid = req.tables[0].table_id;
        let primary_ctx = WriteContext {
            table_id: primary_tid,
            kind: WriteOpKind::BatchWrite,
        };
        let table_ids: Vec<TableId> = req.tables.iter().map(|t| t.table_id).collect();
        self.execute_write_tx_multi(&table_ids, primary_tid, &primary_ctx, |tx| {
            let now_ms = (self.now_ms)();
            let mut seen_keys = BTreeSet::new();
            for table_ops in &req.tables {
                let schema = self.get_table_schema_for_write(tx, table_ops.table_id)?;
                for op in &table_ops.ops {
                    self.apply_batch_write_op(
                        tx,
                        &schema,
                        table_ops.table_id,
                        op,
                        &mut seen_keys,
                        now_ms,
                    )?;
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

    fn apply_batch_write_op(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        table_id: TableId,
        op: &BatchWriteOp,
        seen_keys: &mut BTreeSet<Vec<u8>>,
        now_ms: u64,
    ) -> Result<()> {
        let (key, new_item) = resolve_batch_op(op, &schema.key_schema)?;
        let r_key = keys::row_key(table_id, &key)?;
        if seen_keys.contains(&r_key) {
            return Err(Error::InvalidArgument(
                "duplicate key in single BatchWrite request".into(),
            ));
        }
        enforce_split_range_tx(tx, table_id, &key.pk)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        seen_keys.insert(r_key);
        let (old_item, old_bytes) = load_existing_row(tx, table_id, &key)?;
        if new_item.is_none() && old_item.is_none() {
            return Ok(());
        }
        apply_item_transition(
            tx,
            ItemTransition {
                schema,
                partition_id: self.default_partition_id,
                key: &key,
                old_item: old_item.as_ref(),
                old_logical_bytes: old_bytes,
                new_item,
                timestamp_ms: now_ms,
                emit_cdc: true,
            },
        )
    }
}
