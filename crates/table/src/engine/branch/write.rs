//! Branch-isolated `TableEngine` write operations and pre-image COW capture.

use crate::{
    engine::{
        TableEngine,
        branch_view::{
            apply_branch_transition, decode_row_in_tx, get_key_in_tx, is_main_latest_context,
            require_writable_branch, selector_from_context,
        },
        pipeline::{PreparedDelete, PreparedPut, PreparedUpdate, check_condition},
        projection::enforce_split_range_snapshot,
    },
    expr::{CompiledCondition, compute_put_delete_return},
    keys,
};
use branch::{
    ResolvedBranchView, is_main_latest_selector,
    keys::{
        BRANCH_PIN_PREFIX, BRANCH_TS_PREFIX, OVERLAY_TOMBSTONE, branch_hist_key, branch_ts_key,
        encode_live_value,
    },
};
use contracts::{
    branch::BranchSelector,
    table::{
        DeleteItemReq, DeleteItemResp, Item, PutItemReq, PutItemResp, TABLE_KEY_PREFIX,
        TableBranchContext, TableId, TableKey, UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result};
use volume::{Snapshot, Transaction};

impl TableEngine {
    /// Record an explicit `as_of` millisecond timestamp pointing to the current `store.generation()`.
    pub fn record_branch_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        self.store.transaction_wait(self.write_timeout, |tx| {
            let gen_num = tx.generation();
            tx.put(
                &branch_ts_key(timestamp_ms, gen_num),
                &gen_num.to_be_bytes(),
            )?;
            Ok(gen_num)
        })
    }

    /// Record COW pre-images for mutated `main` keys when active branches or timestamps exist.
    pub(crate) fn record_main_preimages_if_branched(
        &self,
        snap: &Snapshot,
        mutations: &[crate::engine::StagedMutation<'_>],
    ) -> Result<()> {
        if !snap.may_contain_prefix(BRANCH_PIN_PREFIX) && !snap.may_contain_prefix(BRANCH_TS_PREFIX)
        {
            return Ok(());
        }
        let mut keys_to_capture: Vec<(&[u8], Option<Vec<u8>>)> = Vec::new();
        for m in mutations {
            if m.key.starts_with(TABLE_KEY_PREFIX) {
                let encoded = match snap.get(m.key)? {
                    Some(v) => Some(encode_live_value(&v)?),
                    None => None,
                };
                keys_to_capture.push((m.key, encoded));
            }
        }
        if keys_to_capture.is_empty() {
            return Ok(());
        }
        let now_ms = (self.now_ms)();
        self.store.transaction_wait(self.write_timeout, |tx| {
            let write_gen = tx.generation().saturating_add(1);
            for (k, encoded_opt) in &keys_to_capture {
                let hk = branch_hist_key(k, write_gen)?;
                let val = encoded_opt.as_deref().unwrap_or(&[OVERLAY_TOMBSTONE]);
                tx.put(&hk, val)?;
            }
            tx.put(&branch_ts_key(now_ms, write_gen), &write_gen.to_be_bytes())?;
            Ok(())
        })
    }

    fn execute_branch_item_write<T>(
        &self,
        table_id: TableId,
        key: &TableKey,
        sel: &BranchSelector,
        cond: Option<&CompiledCondition<'_>>,
        cond_failure_msg: &str,
        mut apply: impl FnMut(&mut Transaction<'_>, Option<&Item>) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.lock_write_shard(table_id);
        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, table_id, &key.pk)?;
        drop(snap);

        let returned = self.store.transaction_wait(self.write_timeout, |tx| {
            let r_key = keys::row_key(table_id, key)?;
            let old_item = match get_key_in_tx(tx, &view.chain, view.as_of_gen, &r_key)? {
                Some(raw) => Some(decode_row_in_tx(tx, &view.chain, view.as_of_gen, &raw)?),
                None => None,
            };
            check_condition(cond, old_item.as_ref(), cond_failure_msg)?;
            apply(tx, old_item.as_ref())
        })?;
        self.record_write(table_id);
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;

        let returned = self.execute_branch_item_write(
            req.table_id,
            &key,
            sel,
            cond.as_ref(),
            "conditional put check failed",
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedUpdate {
            schema,
            compiled_update,
            cond,
        } = self.prepare_update_item(req)?;

        let returned = self.execute_branch_item_write(
            req.table_id,
            &req.key,
            sel,
            cond.as_ref(),
            "conditional update check failed",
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;

        let returned = self.execute_branch_item_write(
            req.table_id,
            &req.key,
            sel,
            cond.as_ref(),
            "conditional delete check failed",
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
