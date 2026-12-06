//! Branch-isolated `TableEngine` write operations and pre-image COW capture.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        branch_view::{
            TableBranchViewExt, apply_branch_transition, is_main_latest_context,
            require_writable_branch, selector_from_context,
        },
        pipeline::{PreparedDelete, PreparedPut, PreparedUpdate, check_condition},
        projection::enforce_split_range_snapshot,
        write_tx::TableWriteTx,
    },
    expr::{CompiledCondition, compute_put_delete_return},
    keys,
};
use branch::{
    View, is_main_latest_selector,
    keys::{OVERLAY_TOMBSTONE, PIN, TS, branch_hist_key, branch_ts_key, encode_live_value},
};
use contracts::{
    branch::{BranchId, BranchSelector},
    table::{
        ConditionCheck, DeleteItemReq, DeleteItemResp, Item, PutItemReq, PutItemResp,
        TABLE_KEY_PREFIX, TableBranchContext, TableConflict, TableId, TableKey, UpdateItemReq,
        UpdateItemResp,
    },
};
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;

const BRANCH_OVERLAY_LOCK_SHARDS: usize = 64;
static BRANCH_OVERLAY_LOCKS: [CachePadded<Mutex<()>>; BRANCH_OVERLAY_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; BRANCH_OVERLAY_LOCK_SHARDS];

fn branch_lock_shard(branch_id: &BranchId) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in branch_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (BRANCH_OVERLAY_LOCK_SHARDS - 1)
}

struct BranchItemWrite<'a> {
    table_id: TableId,
    branch_id: &'a BranchId,
    key: &'a TableKey,
    sel: &'a BranchSelector,
    cond: Option<&'a CompiledCondition<'a>>,
    cond_check: ConditionCheck,
    kind: WriteOpKind,
}

impl TableEngine {
    /// Record an explicit `as_of` millisecond timestamp pointing to the current `store.generation()`.
    pub fn record_branch_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        let ctx = WriteContext {
            table_id: TableId(0),
            kind: WriteOpKind::BranchTimestamp,
        };
        self.bridge.before_write(&ctx)?;
        let gen_num = self.execute_write_tx(TableId(0), &ctx, |tx| {
            let gen_num = tx
                .snapshot_ref()
                .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?
                .generation();
            tx.put_branch_kv(
                &branch_ts_key(timestamp_ms, gen_num),
                &gen_num.to_be_bytes(),
            )?;
            Ok(gen_num)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(gen_num)
    }

    /// Stage COW pre-images into `wtx` for mutated `main` keys when active branches or timestamps exist.
    pub(crate) fn stage_main_preimages_if_branched(&self, wtx: &mut TableWriteTx) -> Result<()> {
        let Some(snap) = wtx.snapshot_ref() else {
            return Ok(());
        };
        if !snap.may_contain_prefix(PIN) && !snap.may_contain_prefix(TS) {
            return Ok(());
        }
        let snap_gen = snap.generation();
        let mut keys_to_capture: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for m in wtx.staged_mutations() {
            if m.key.starts_with(TABLE_KEY_PREFIX) {
                let encoded = match snap.get(m.key)? {
                    Some(v) => Some(encode_live_value(&v)?),
                    None => None,
                };
                keys_to_capture.push((m.key.to_vec(), encoded));
            }
        }
        if keys_to_capture.is_empty() {
            return Ok(());
        }
        let now_ms = (self.now_ms)();
        let cur_gen = self.store.generation().unwrap_or(snap_gen).max(snap_gen);
        let write_gen = cur_gen.saturating_add(1);
        for (k, encoded_opt) in &keys_to_capture {
            let hk = branch_hist_key(k, write_gen)?;
            let val = encoded_opt.as_deref().unwrap_or(&[OVERLAY_TOMBSTONE]);
            wtx.put_branch_kv(&hk, val)?;
        }
        wtx.put_branch_kv(&branch_ts_key(now_ms, write_gen), &write_gen.to_be_bytes())
    }

    fn execute_branch_item_write<T>(
        &self,
        write: BranchItemWrite<'_>,
        apply: impl FnOnce(&mut TableWriteTx, Option<&Item>) -> Result<T>,
    ) -> Result<T> {
        let ctx = WriteContext {
            table_id: write.table_id,
            kind: write.kind,
        };
        self.bridge.before_write(&ctx)?;

        let returned = {
            let _write_guard = self.lock_write_shard(write.table_id);
            let _branch_guard = BRANCH_OVERLAY_LOCKS[branch_lock_shard(write.branch_id)].lock();
            self.run_write_tx_locked(write.table_id, &ctx, |tx| {
                let snap = tx
                    .snapshot_ref()
                    .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
                let view = View::open(snap, write.sel)?;
                enforce_split_range_snapshot(snap, write.table_id, &write.key.pk)?;
                let r_key = keys::row_key(write.table_id, write.key)?;
                let old_item = match view.get_key(snap, &r_key)? {
                    Some(raw) => Some(view.decode_row(snap, tx.slab_port(), &raw)?),
                    None => None,
                };
                check_condition(write.cond, old_item.as_ref(), write.cond_check)?;
                apply(tx, old_item.as_ref())
            })?
        };
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(write.table_id);
        Ok(returned)
    }

    pub fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<PutItemResp> {
        if is_main_latest_context(ctx) {
            return self.put_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.put_item_selector(req, Some(&sel))
    }

    pub fn put_item_selector(
        &self,
        req: &PutItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<PutItemResp> {
        if is_main_latest_selector(selector) {
            return self.put_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                table_id: req.table_id,
                branch_id: &branch_id,
                key: &key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Put,
                kind: WriteOpKind::PutItem,
            },
            |tx, old_item| {
                apply_branch_transition(tx, &branch_id, &schema, &key, old_item, Some(&req.item))?;
                compute_put_delete_return(req.return_values, old_item, Some(&req.item))
            },
        )?;
        Ok(PutItemResp {
            attributes: returned,
        })
    }

    pub fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<UpdateItemResp> {
        if is_main_latest_context(ctx) {
            return self.update_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.update_item_selector(req, Some(&sel))
    }

    pub fn update_item_selector(
        &self,
        req: &UpdateItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<UpdateItemResp> {
        if is_main_latest_selector(selector) {
            return self.update_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedUpdate {
            schema,
            compiled_update,
            cond,
        } = self.prepare_update_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                table_id: req.table_id,
                branch_id: &branch_id,
                key: &req.key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Update,
                kind: WriteOpKind::UpdateItem,
            },
            |tx, old_item| {
                let (new_item, returned) = compiled_update.apply(
                    old_item,
                    &req.key,
                    &schema.key_schema,
                    req.return_values,
                )?;
                apply_branch_transition(
                    tx,
                    &branch_id,
                    &schema,
                    &req.key,
                    old_item,
                    Some(&new_item),
                )?;
                Ok(returned)
            },
        )?;
        Ok(UpdateItemResp {
            attributes: returned,
        })
    }

    pub fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<DeleteItemResp> {
        if is_main_latest_context(ctx) {
            return self.delete_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.delete_item_selector(req, Some(&sel))
    }

    pub fn delete_item_selector(
        &self,
        req: &DeleteItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<DeleteItemResp> {
        if is_main_latest_selector(selector) {
            return self.delete_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                table_id: req.table_id,
                branch_id: &branch_id,
                key: &req.key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Delete,
                kind: WriteOpKind::DeleteItem,
            },
            |tx, old_item| {
                if old_item.is_some() {
                    apply_branch_transition(tx, &branch_id, &schema, &req.key, old_item, None)?;
                }
                compute_put_delete_return(req.return_values, old_item, None)
            },
        )?;
        Ok(DeleteItemResp {
            attributes: returned,
        })
    }
}
