//! Bounded multi-item `BatchGetItem` and `BatchWriteItem` execution pipeline.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        pipeline::{decode_and_project_row, load_existing_row},
        projection::{
            ItemTransition, apply_item_transition, check_split_range, enforce_split_range_tx,
            load_split_state_snapshot, validate_key_against_schema,
            validate_platform_key_not_reserved,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::TableWriteTx,
    },
    expr::CompiledProjection,
    keys,
};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteResp, Item, KeySchema, MAX_PLATFORM_ITEM_BYTES, TableId, TableKey, TableSchema,
    validate_item_with_limit,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeSet};
use volume::Snapshot;

struct BatchDecodeCtx<'a> {
    slab: &'a dyn contracts::slab::SlabPort,
    proj: Option<&'a CompiledProjection>,
    max_item_bytes: usize,
}

fn store_projected_item(item: Item, entries: &[(Vec<u8>, usize)], results: &mut [Option<Item>]) {
    if let Some((last, rest)) = entries.split_last() {
        for &(_, orig_idx) in rest {
            results[orig_idx] = Some(item.clone());
        }
        results[last.1] = Some(item);
    }
}

fn prepare_sorted_batch_keys(
    snap: &Snapshot,
    entry: &BatchGetTableKeys,
    key_schema: &KeySchema,
) -> Result<Vec<(Vec<u8>, usize)>> {
    let fence = load_split_state_snapshot(snap, entry.table_id)?;
    let mut keyed = Vec::with_capacity(entry.keys.len());
    for (idx, key) in entry.keys.iter().enumerate() {
        validate_key_against_schema(key, key_schema)?;
        check_split_range(&fence, entry.table_id, &key.pk)?;
        keyed.push((keys::row_key(entry.table_id, key)?, idx));
    }
    keyed.sort_unstable_by(|(a_key, a_idx), (b_key, b_idx)| {
        a_key.cmp(b_key).then_with(|| a_idx.cmp(b_idx))
    });
    Ok(keyed)
}

fn dedup_sorted_keys(keyed: &[(Vec<u8>, usize)]) -> (Vec<&[u8]>, Vec<std::ops::Range<usize>>) {
    let mut unique_refs = Vec::with_capacity(keyed.len());
    let mut spans = Vec::with_capacity(keyed.len());
    let mut offset = 0usize;
    for run in keyed.chunk_by(|a, b| a.0 == b.0) {
        unique_refs.push(run[0].0.as_slice());
        spans.push(offset..offset + run.len());
        offset += run.len();
    }
    (unique_refs, spans)
}

fn visit_sorted_batch_chunk(
    snap: &Snapshot,
    ctx: &BatchDecodeCtx<'_>,
    keys: &[&[u8]],
    spans: &[std::ops::Range<usize>],
    keyed: &[(Vec<u8>, usize)],
    results: &mut [Option<Item>],
) -> Result<()> {
    let mut cursor = 0usize;
    while cursor < keys.len() {
        let mut visited = 0usize;
        let mut cb_err = false;
        let res = snap.visit_inline_sorted(&keys[cursor..], |rel_idx, opt_raw| {
            visited = rel_idx + 1;
            if let Some(raw) = opt_raw {
                let item =
                    decode_and_project_row(snap, ctx.slab, raw, ctx.proj, ctx.max_item_bytes)
                        .inspect_err(|_| cb_err = true)?;
                let span = &spans[cursor + rel_idx];
                store_projected_item(item, &keyed[span.start..span.end], results);
            }
            Ok(())
        });
        match res {
            Ok(()) => break,
            Err(Error::Corruption(ref msg))
                if !cb_err && msg.as_ref() == "inline point query found an overflow value" =>
            {
                let overflow_idx = cursor + visited;
                if overflow_idx >= keys.len() {
                    return res;
                }
                if let Some(item) = snap.get_with(keys[overflow_idx], |raw| {
                    decode_and_project_row(snap, ctx.slab, raw, ctx.proj, ctx.max_item_bytes)
                })? {
                    let span = &spans[overflow_idx];
                    store_projected_item(item, &keyed[span.start..span.end], results);
                }
                cursor = overflow_idx + 1;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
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
    pub(crate) fn batch_get_impl(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let mut any_platform = false;
        for entry in &req.tables {
            if self.get_table_schema(entry.table_id)?.is_platform_managed() {
                any_platform = true;
            }
            if entry.consistent_read {
                self.bridge.read_fence(entry.table_id, None)?;
            }
        }
        let run = || {
            let snap = self.store.snapshot()?;
            let mut tables_out = Vec::with_capacity(req.tables.len());
            for entry in &req.tables {
                tables_out.push(self.load_batch_get_table(&snap, entry)?);
            }
            Ok(BatchGetResp { tables: tables_out })
        };
        if any_platform {
            model::io::with_class(model::io::Class::Control, run)
        } else {
            run()
        }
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
        let items = if entry.keys.is_empty() {
            Vec::new()
        } else {
            let decode_ctx = BatchDecodeCtx {
                slab: self.slab_port().as_ref(),
                proj: proj.as_ref(),
                max_item_bytes: schema.max_item_bytes(),
            };
            let keyed = prepare_sorted_batch_keys(snap, entry, &schema.key_schema)?;
            let (unique_refs, spans) = dedup_sorted_keys(&keyed);
            let mut results = vec![None; entry.keys.len()];
            let chunk_cap = volume::tree::MAX_INLINE_LOOKUPS;
            for (chunk_idx, key_chunk) in unique_refs.chunks(chunk_cap).enumerate() {
                let offset = chunk_idx * chunk_cap;
                visit_sorted_batch_chunk(
                    snap,
                    &decode_ctx,
                    key_chunk,
                    &spans[offset..offset + key_chunk.len()],
                    &keyed,
                    &mut results,
                )?;
            }
            results.into_iter().flatten().collect()
        };
        self.record_read(entry.table_id);
        Ok(BatchGetTableItems {
            table_id: entry.table_id,
            items,
            unprocessed_keys: Vec::new(),
        })
    }

    pub(crate) fn batch_write_impl(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let exceeds_user_cap = req.validate().is_err();
        let mut any_platform = false;
        for table_ops in &req.tables {
            if exceeds_user_cap {
                let schema = self.get_table_schema(table_ops.table_id)?;
                if schema.is_platform_managed() {
                    any_platform = true;
                }
                let max_item_bytes = schema.max_item_bytes();
                for op in &table_ops.ops {
                    if let BatchWriteOp::Put(item) = op {
                        validate_item_with_limit(item, max_item_bytes)?;
                    }
                }
            } else if self.schema_catalog.peek_is_platform(table_ops.table_id) {
                any_platform = true;
            }
            let ctx = WriteContext {
                table_id: table_ops.table_id,
                kind: WriteOpKind::BatchWrite,
            };
            self.bridge.before_write(&ctx)?;
        }

        let run = || {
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
                        self.apply_batch_write_op(tx, &schema, op, &mut seen_keys, now_ms)?;
                    }
                }
                Ok(())
            })?;

            let commit_gen = self.store.generation()?;
            for table_ops in &req.tables {
                self.record_write(table_ops.table_id);
                let ctx = WriteContext {
                    table_id: table_ops.table_id,
                    kind: WriteOpKind::BatchWrite,
                };
                self.bridge.after_commit(&ctx, commit_gen)?;
            }
            Ok(BatchWriteResp {
                unprocessed: Vec::new(),
            })
        };
        if any_platform {
            model::io::with_class(model::io::Class::Control, run)
        } else {
            run()
        }
    }

    fn apply_batch_write_op(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        op: &BatchWriteOp,
        seen_keys: &mut BTreeSet<Vec<u8>>,
        now_ms: u64,
    ) -> Result<()> {
        let table_id = schema.id;
        if let BatchWriteOp::Put(item) = op {
            validate_item_with_limit(item, schema.max_item_bytes())?;
        }
        let (key, new_item) = resolve_batch_op(op, &schema.key_schema)?;
        if new_item.is_some() {
            validate_platform_key_not_reserved(schema, &key)?;
        }
        let r_key = keys::row_key(table_id, &key)?;
        if seen_keys.contains(&r_key) {
            return Err(Error::InvalidArgument(
                "duplicate key in single BatchWrite request".into(),
            ));
        }
        enforce_split_range_tx(tx, table_id, &key.pk)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        seen_keys.insert(r_key);
        self.with_table_io_class(schema, || {
            let (old_item, old_bytes) =
                load_existing_row(tx, table_id, &key, schema.max_item_bytes())?;
            if let (None, None) = (&new_item, &old_item) {
                return Ok(());
            }
            let transition = ItemTransition {
                schema,
                partition_id: self.default_partition_id,
                key: &key,
                old_item: old_item.as_ref(),
                old_logical_bytes: old_bytes,
                new_item,
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            };
            apply_item_transition(tx, transition)
        })
    }
}
