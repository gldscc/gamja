//! Bounded multi-item `BatchGetItem` and `BatchWriteItem` execution pipeline.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        pipeline::decode_and_project_row,
        projection::{
            ItemTransition, apply_item_transition, check_split_range, enforce_split_range_tx,
            load_row_preimage_tx, load_split_state_snapshot, validate_key_against_schema,
            validate_platform_key_not_reserved,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, is_write_op_limit_error},
    },
    expr::CompiledProjection,
    keys,
};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteResp, BatchWriteTableOps, Item, KeySchema, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    sync::Arc,
};
use volume::{AppendedPageBudgetExceeded, Snapshot};

struct BatchDecodeCtx<'a> {
    slab: &'a dyn contracts::slab::SlabPort,
    proj: Option<&'a CompiledProjection>,
    max_item_bytes: usize,
}

#[derive(Debug)]
enum BatchRejectReason {
    /// Local CoW commit rolled back because this single item exceeded the appended-page budget.
    PageBudget { key: TableKey },
    /// Definite pre-commit capacity or local reserve rejection before writing.
    Capacity,
}

#[derive(Debug)]
struct BatchRejectedItem<'a> {
    table_id: TableId,
    op: &'a BatchWriteOp,
    reason: BatchRejectReason,
}

#[derive(Debug)]
struct BatchOutcome<'a> {
    committed: usize,
    rejected: Vec<BatchRejectedItem<'a>>,
    untouched: &'a [(TableId, &'a BatchWriteOp)],
    stop_error: Option<Error>,
}

impl BatchOutcome<'_> {
    fn into_batch_write_resp(self) -> Result<BatchWriteResp> {
        // Single wire rule: did anything commit in this request?
        if self.committed > 0 {
            let mut unprocessed = Vec::with_capacity(self.rejected.len() + self.untouched.len());
            unprocessed.extend(self.rejected.iter().map(|item| (item.table_id, item.op)));
            unprocessed.extend(self.untouched.iter().copied());
            return Ok(BatchWriteResp {
                unprocessed: unprocessed_batch_items(&unprocessed),
            });
        }
        let page_rejected: Vec<_> = self
            .rejected
            .iter()
            .filter_map(|item| match &item.reason {
                BatchRejectReason::PageBudget { key } => {
                    Some(format!("item {key:?} in table {}", item.table_id))
                }
                BatchRejectReason::Capacity => None,
            })
            .collect();
        if !page_rejected.is_empty() {
            return Err(Error::InvalidArgument(
                format!(
                    "{}: {}",
                    TableEngine::HISTORY_WRITE_PAGE_LIMIT_ERROR,
                    page_rejected.join(", ")
                )
                .into(),
            ));
        }
        if let Some(error) = self.stop_error {
            return Err(error);
        }
        Ok(BatchWriteResp {
            unprocessed: unprocessed_batch_items(self.untouched),
        })
    }
}

fn is_ambiguous_batch_error(error: &Error) -> bool {
    matches!(error, Error::OutcomeUnknown(_))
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
            if let Some(raw) = opt_raw
                && let Some(item) =
                    decode_and_project_row(snap, ctx.slab, raw, ctx.proj, ctx.max_item_bytes)
                        .inspect_err(|_| cb_err = true)?
            {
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
                if let Some(Some(item)) = snap.get_with(keys[overflow_idx], |raw| {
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
        req.validate_structure()?;
        let mut any_platform = false;
        let mut items = Vec::new();
        for table_ops in &req.tables {
            any_platform |= self.schema_catalog.peek_is_platform(table_ops.table_id);
            items.extend(table_ops.ops.iter().map(|op| (table_ops.table_id, op)));
        }

        let run = || self.commit_batch_write(&items);
        if any_platform {
            model::io::with_class(model::io::Class::Control, run)
        } else {
            run()
        }
    }

    fn commit_batch_write(&self, items: &[(TableId, &BatchWriteOp)]) -> Result<BatchWriteResp> {
        self.execute_batch_write(items)?.into_batch_write_resp()
    }

    fn execute_batch_write<'a>(
        &self,
        items: &'a [(TableId, &'a BatchWriteOp)],
    ) -> Result<BatchOutcome<'a>> {
        let mut offset = 0;
        let mut committed = 0;
        let mut chunk_ends = vec![items.len()];
        let mut rejected = Vec::new();
        let mut stop_error = None;
        let mut validated_limits = BTreeMap::new();
        while let Some(&end) = chunk_ends.last() {
            let chunk = &items[offset..end];
            let Some(&(primary_tid, _)) = chunk.first() else {
                chunk_ends.pop();
                continue;
            };
            let ctx = batch_write_context(primary_tid);
            let table_ids: Vec<_> = chunk
                .iter()
                .map(|(id, _)| *id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let validate_request = validated_limits.is_empty();
            let mut staged = 0;
            let mut singleton_key = None;
            let mut commit = || {
                for &id in &table_ids {
                    self.bridge.before_write(&batch_write_context(id))?;
                }
                self.execute_write_tx_multi(&table_ids, primary_tid, &ctx, |tx| {
                    // Share schema resolutions across passes on this snapshot only.
                    let mut schemas = BTreeMap::new();
                    if validate_request {
                        self.validate_batch_write(tx, items, &mut schemas, &mut validated_limits)?;
                    }
                    staged =
                        self.stage_batch_write_chunk(tx, chunk, &mut schemas, &validated_limits)?;
                    if validate_request {
                        // Clear the logical limits for later items before committing any prefix.
                        // Only the actual CoW commit can enforce the appended-page budget.
                        self.validate_single_item_sizes(
                            tx,
                            &items[offset + staged..],
                            &mut schemas,
                        )?;
                    }
                    if let [(id, op)] = &chunk[..staged] {
                        let schema = self.batch_write_schema(tx, &mut schemas, *id)?;
                        singleton_key =
                            Some(resolve_batch_op(op, &schema.key_schema)?.0.into_owned());
                    }
                    Ok(())
                })
            };
            let result = commit();
            match result {
                Ok(()) => {}
                Err(error)
                    if staged > 0 && AppendedPageBudgetExceeded::from_error(&error).is_some() =>
                {
                    if let Some(key) = singleton_key {
                        rejected.push(BatchRejectedItem {
                            table_id: primary_tid,
                            op: chunk[0].1,
                            reason: BatchRejectReason::PageBudget { key },
                        });
                        offset += 1;
                    } else {
                        // Retry only the rejected prefix, left half first, before its untouched tail.
                        let staged_end = offset + staged;
                        if staged_end < end {
                            chunk_ends.push(staged_end);
                        }
                        chunk_ends.push(offset + staged / 2);
                    }
                    continue;
                }
                Err(error) if is_ambiguous_batch_error(&error) => return Err(error),
                Err(error) => {
                    if matches!(error, Error::ResourceExhausted(_)) {
                        let rejected_len = if staged > 0 { staged } else { chunk.len() };
                        rejected.extend(chunk[..rejected_len].iter().map(|&(table_id, op)| {
                            BatchRejectedItem {
                                table_id,
                                op,
                                reason: BatchRejectReason::Capacity,
                            }
                        }));
                        offset += rejected_len;
                    }
                    stop_error = Some(error);
                    break;
                }
            }

            let committed_chunk = &chunk[..staged];
            committed += staged;
            offset += staged;
            let committed_tables: BTreeSet<_> = committed_chunk.iter().map(|(id, _)| *id).collect();
            let notify = self.store.generation().and_then(|generation| {
                for id in committed_tables {
                    self.record_write(id);
                    self.bridge
                        .after_commit(&batch_write_context(id), generation)?;
                }
                Ok(())
            });
            if notify.is_err() {
                // The commit already landed. Report only items whose chunks never ran.
                break;
            }
        }
        Ok(BatchOutcome {
            committed,
            rejected,
            untouched: &items[offset..],
            stop_error,
        })
    }

    fn batch_write_schema<'a>(
        &self,
        tx: &TableWriteTx,
        schemas: &'a mut BTreeMap<TableId, Arc<TableSchema>>,
        table_id: TableId,
    ) -> Result<&'a TableSchema> {
        let schema: &Arc<TableSchema> = match schemas.entry(table_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(self.get_table_schema_for_write(tx, table_id)?),
        };
        Ok(schema)
    }

    fn validate_batch_write(
        &self,
        tx: &TableWriteTx,
        items: &[(TableId, &BatchWriteOp)],
        schemas: &mut BTreeMap<TableId, Arc<TableSchema>>,
        validated_limits: &mut BTreeMap<TableId, usize>,
    ) -> Result<()> {
        let mut seen_keys = BTreeSet::new();
        for &(table_id, op) in items {
            let schema = self.batch_write_schema(tx, schemas, table_id)?;
            let limit = schema.max_item_bytes();
            validate_batch_op(op, limit, None)?;
            validated_limits.insert(table_id, limit);
            let (key, new_item) = resolve_batch_op(op, &schema.key_schema)?;
            if new_item.is_some() {
                validate_platform_key_not_reserved(schema, &key)?;
            }
            if !seen_keys.insert(keys::row_key(table_id, &key)?) {
                return Err(Error::InvalidArgument(
                    "duplicate key in single BatchWrite request".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_single_item_sizes(
        &self,
        tx: &mut TableWriteTx,
        items: &[(TableId, &BatchWriteOp)],
        schemas: &mut BTreeMap<TableId, Arc<TableSchema>>,
    ) -> Result<()> {
        let now_ms = (self.now_ms)();
        let mut preimage_sizes = BTreeMap::new();
        for &(table_id, op) in items {
            let schema = self.batch_write_schema(tx, schemas, table_id)?;
            tx.probe_empty_overlay(|probe| {
                self.apply_batch_write_op(probe, schema, op, now_ms)?;
                self.validate_batch_write_bytes(probe, &mut preimage_sizes, false)
            })?;
        }
        Ok(())
    }

    fn stage_batch_write_chunk(
        &self,
        tx: &mut TableWriteTx,
        items: &[(TableId, &BatchWriteOp)],
        schemas: &mut BTreeMap<TableId, Arc<TableSchema>>,
        validated_limits: &BTreeMap<TableId, usize>,
    ) -> Result<usize> {
        self.limit_table_write_ops(tx)?;
        let now_ms = (self.now_ms)();
        let mut preimage_sizes = BTreeMap::new();
        for (idx, &(table_id, op)) in items.iter().enumerate() {
            let schema = self.batch_write_schema(tx, schemas, table_id)?;
            validate_batch_op(
                op,
                schema.max_item_bytes(),
                validated_limits.get(&table_id).copied(),
            )?;
            match tx.with_savepoint(|tx| {
                self.apply_batch_write_op(tx, schema, op, now_ms)?;
                self.validate_batch_write_bytes(tx, &mut preimage_sizes, idx > 0)
            }) {
                // Roll back the entire item, then retry it against the next chunk's snapshot.
                Err(error)
                    if idx > 0
                        && (is_write_op_limit_error(&error)
                            || Self::is_write_byte_limit_error(&error)) =>
                {
                    return Ok(idx);
                }
                result => result?,
            }
        }
        Ok(items.len())
    }

    fn apply_batch_write_op(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        op: &BatchWriteOp,
        now_ms: u64,
    ) -> Result<()> {
        let table_id = schema.id;
        let (key, new_item) = resolve_batch_op(op, &schema.key_schema)?;
        if new_item.is_some() {
            validate_platform_key_not_reserved(schema, &key)?;
        }
        let r_key = keys::row_key(table_id, &key)?;
        enforce_split_range_tx(tx, table_id, &key.pk)?;
        enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
        self.with_table_io_class(schema, || {
            let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
            if let (None, None) = (&new_item, &old.item) {
                return Ok(());
            }
            let transition = ItemTransition {
                schema,
                partition_id: self.default_partition_id,
                key: &key,
                old_item: old.item.as_ref(),
                old_logical_bytes: old.logical_bytes,
                new_item,
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            };
            apply_item_transition(tx, transition)
        })
    }
}

fn validate_batch_op(
    op: &BatchWriteOp,
    limit: usize,
    validated_limit: Option<usize>,
) -> Result<()> {
    // Only the byte ceiling affects tree validation. Keys are resolved
    // against the current schema on every attempt, including retries.
    if validated_limit == Some(limit) {
        return Ok(());
    }
    #[cfg(test)]
    if matches!(op, BatchWriteOp::Put(_)) {
        validation_tests::VISITS.with(|n| n.set(n.get() + 1));
    }
    op.validate_with_limit(limit)
}

#[cfg(test)]
mod validation_tests;

fn batch_write_context(table_id: TableId) -> WriteContext {
    WriteContext {
        table_id,
        kind: WriteOpKind::BatchWrite,
    }
}

fn unprocessed_batch_items(items: &[(TableId, &BatchWriteOp)]) -> Vec<BatchWriteTableOps> {
    items
        .chunk_by(|a, b| a.0 == b.0)
        .map(|group| BatchWriteTableOps {
            table_id: group[0].0,
            ops: group.iter().map(|(_, op)| (*op).clone()).collect(),
        })
        .collect()
}

#[cfg(test)]
mod write_tests;
