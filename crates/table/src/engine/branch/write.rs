//! Branch-isolated `TableEngine` write operations and pre-image COW capture.

use crate::{
    engine::{
        TableEngine,
        branch_view::{
            BRANCH_PIN_PREFIX, BRANCH_TS_PREFIX, OVERLAY_TOMBSTONE, ResolvedBranchView,
            apply_branch_transition, branch_hist_key, branch_ts_key, decode_row_in_tx,
            encode_live_overlay, get_key_in_tx, is_main_latest_context, is_main_latest_selector,
            require_writable_branch, selector_from_context,
        },
        projection::{enforce_split_range_snapshot, validate_key_against_schema},
    },
    expr::{CompiledCondition, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        DeleteItemReq, DeleteItemResp, PutItemReq, PutItemResp, TABLE_KEY_PREFIX,
        TableBranchContext, TableKey, UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result};
use volume::Snapshot;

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
                    Some(v) => Some(encode_live_overlay(&v)?),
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
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        validate_key_against_schema(&key, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let _guard = self.lock_write_shard(req.table_id);
        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &key.pk)?;
        drop(snap);

        let returned = self.store.transaction_wait(self.write_timeout, |tx| {
            let r_key = keys::row_key(req.table_id, &key)?;
            let old_item = match get_key_in_tx(tx, &view.chain, view.as_of_gen, &r_key)? {
                Some(raw) => Some(decode_row_in_tx(tx, &view.chain, view.as_of_gen, &raw)?),
                None => None,
            };
            if let Some(c) = &cond
                && !c.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("conditional put check failed".into()));
            }
            apply_branch_transition(
                tx,
                &branch_id,
                &schema,
                &key,
                old_item.as_ref(),
                Some(&req.item),
            )?;
            compute_put_delete_return(req.return_values, old_item.as_ref(), Some(&req.item))
        })?;
        self.record_write(req.table_id);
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
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let compiled_update = CompiledUpdate::compile(&req.update)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let _guard = self.lock_write_shard(req.table_id);
        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        drop(snap);

        let returned = self.store.transaction_wait(self.write_timeout, |tx| {
            let r_key = keys::row_key(req.table_id, &req.key)?;
            let old_item = match get_key_in_tx(tx, &view.chain, view.as_of_gen, &r_key)? {
                Some(raw) => Some(decode_row_in_tx(tx, &view.chain, view.as_of_gen, &raw)?),
                None => None,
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
            apply_branch_transition(
                tx,
                &branch_id,
                &schema,
                &req.key,
                old_item.as_ref(),
                Some(&new_item),
            )?;
            Ok(returned)
        })?;
        self.record_write(req.table_id);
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
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let cond = req
            .condition
            .as_ref()
            .map(CompiledCondition::compile)
            .transpose()?;

        let _guard = self.lock_write_shard(req.table_id);
        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        drop(snap);

        let returned = self.store.transaction_wait(self.write_timeout, |tx| {
            let r_key = keys::row_key(req.table_id, &req.key)?;
            let old_item = match get_key_in_tx(tx, &view.chain, view.as_of_gen, &r_key)? {
                Some(raw) => Some(decode_row_in_tx(tx, &view.chain, view.as_of_gen, &raw)?),
                None => None,
            };
            if let Some(c) = &cond
                && !c.eval_opt(old_item.as_ref())?
            {
                return Err(Error::Conflict("conditional delete check failed".into()));
            }
            if old_item.is_some() {
                apply_branch_transition(
                    tx,
                    &branch_id,
                    &schema,
                    &req.key,
                    old_item.as_ref(),
                    None,
                )?;
            }
            compute_put_delete_return(req.return_values, old_item.as_ref(), None)
        })?;
        self.record_write(req.table_id);
        Ok(DeleteItemResp {
            attributes: returned,
        })
    }
}
