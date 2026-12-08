use contracts::table::TransactWriteAction;
use s3s::S3Result;

use super::{quota::delete_data, quota_refund::RefundTarget, records::*, *};

pub(super) fn validate_charge_reservation(res: &ChargeReservation) -> S3Result<()> {
    if res.refunded.slots > res.slots || res.refunded.bytes > res.bytes {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart charge reservation progress"
        ));
    }
    Ok(())
}

pub(super) struct ChargeReservationRefundTarget<'a> {
    pub(super) state: &'a crate::server::State,
    pub(super) res: Loaded<ChargeReservation>,
    pub(super) release_mem: bool,
}

impl RefundTarget for ChargeReservationRefundTarget<'_> {
    fn remaining(&self) -> (u64, u64) {
        (
            self.res.value.slots - self.res.value.refunded.slots,
            self.res.value.bytes - self.res.value.refunded.bytes,
        )
    }

    fn finalize_action_count(&self) -> usize {
        1
    }

    fn checkpoint_action(
        &self,
        drained_slots: u64,
        drained_bytes: u64,
    ) -> S3Result<(TransactWriteAction, model::ChunkId)> {
        let mut next = self.res.value.clone();
        next.refunded.slots = next.refunded.slots.saturating_add(drained_slots);
        next.refunded.bytes = next.refunded.bytes.saturating_add(drained_bytes);
        let ttl = next
            .touched
            .saturating_add(self.state.config.multipart.multipart_ttl.as_secs());
        let (item, next_rev) =
            build_multipart_item(MP_PK_CHARGE, &next.id, &encode(&next)?, Some(ttl))?;
        Ok((
            TransactWriteAction::Put {
                table_id: self.state.s3_tables.multipart,
                item,
                condition: Some(rev_cond(self.res.rev)),
            },
            next_rev,
        ))
    }

    fn apply_checkpoint(
        &mut self,
        drained_slots: u64,
        drained_bytes: u64,
        next_rev: model::ChunkId,
    ) {
        self.res.value.refunded.slots = self.res.value.refunded.slots.saturating_add(drained_slots);
        self.res.value.refunded.bytes = self.res.value.refunded.bytes.saturating_add(drained_bytes);
        self.res.rev = next_rev;
    }

    fn finalize_actions(&self) -> S3Result<Vec<TransactWriteAction>> {
        Ok(vec![TransactWriteAction::Delete {
            table_id: self.state.s3_tables.multipart,
            key: multipart_key(MP_PK_CHARGE, &self.res.value.id),
            condition: Some(rev_cond(self.res.rev)),
        }])
    }

    fn reload(&mut self) -> S3Result<bool> {
        let Some(reloaded) = load_charge_reservation(self.state, &self.res.value.id)? else {
            return Ok(false);
        };
        validate_charge_reservation(&reloaded.value)?;
        self.res = reloaded;
        Ok(true)
    }

    fn release_in_memory_quota(&self) -> bool {
        self.release_mem
    }
}

pub(super) fn prepare_intent_state(
    state: &crate::server::State,
    record_key: &str,
    intent: &Loaded<Intent>,
) -> S3Result<Option<(Loaded<Upload>, u64)>> {
    if record_key != intent_sk(&intent.value.upload, &intent.value.id)
        || !(1..=10000).contains(&intent.value.part)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let Some(upload) = load_upload_raw(state, &intent.value.upload)? else {
        if load_intent(state, record_key)?.is_none() {
            return Ok(None);
        }
        return Err(s3s::s3_error!(InternalError, "Orphaned multipart intent"));
    };
    if intent.value.dataset != upload.value.dataset
        || intent.value.new_charge < PART_CHARGE
        || intent
            .value
            .old_data
            .as_ref()
            .is_some_and(|old| old == &intent.value.new_data)
        || intent.value.old_data.is_none() && intent.value.old_charge != 0
        || intent.value.old_data.is_some() && intent.value.old_charge < PART_CHARGE
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart intent identity/charge"
        ));
    }
    let total_refund = if intent.value.published {
        if let Some(old) = &intent.value.old_data {
            if load_part(state, &upload.value, intent.value.part)?
                .is_some_and(|current| current.value.part.data == *old)
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Cleanup attempted to delete current part"
                ));
            }
            delete_data(state, intent.value.dataset, &intent.value.upload, old)?;
        }
        intent.value.old_charge
    } else {
        if load_part(state, &upload.value, intent.value.part)?
            .is_some_and(|part| part.value.part.data == intent.value.new_data)
        {
            return Err(s3s::s3_error!(
                InternalError,
                "Prepared intent is already visible"
            ));
        }
        delete_data(
            state,
            intent.value.dataset,
            &intent.value.upload,
            &intent.value.new_data,
        )?;
        if upload.value.inflight.as_deref() != Some(&intent.value.id) {
            if load_intent(state, record_key)?.is_none() {
                return Ok(None);
            }
            return Err(s3s::s3_error!(
                InternalError,
                "Multipart intent ownership mismatch"
            ));
        }
        intent.value.new_charge
    };
    if intent.value.refunded.slots != 0 || intent.value.refunded.bytes > total_refund {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart intent refund progress"
        ));
    }
    Ok(Some((upload, total_refund)))
}

pub(super) struct IntentRefundTarget<'a> {
    pub(super) state: &'a crate::server::State,
    pub(super) record_key: &'a str,
    pub(super) intent: Loaded<Intent>,
    pub(super) upload: Loaded<Upload>,
    pub(super) total_refund: u64,
}

impl RefundTarget for IntentRefundTarget<'_> {
    fn remaining(&self) -> (u64, u64) {
        (0, self.total_refund - self.intent.value.refunded.bytes)
    }

    fn finalize_action_count(&self) -> usize {
        if self.intent.value.published { 1 } else { 2 }
    }

    fn checkpoint_action(
        &self,
        drained_slots: u64,
        drained_bytes: u64,
    ) -> S3Result<(TransactWriteAction, model::ChunkId)> {
        debug_assert_eq!(drained_slots, 0);
        let mut next = self.intent.value.clone();
        next.refunded.bytes = next.refunded.bytes.saturating_add(drained_bytes);
        let ttl = upload_ttl_secs(&self.upload.value, self.state);
        let (item, next_rev) =
            build_multipart_item(MP_PK_INTENT, self.record_key, &encode(&next)?, Some(ttl))?;
        Ok((
            TransactWriteAction::Put {
                table_id: self.state.s3_tables.multipart,
                item,
                condition: Some(rev_cond(self.intent.rev)),
            },
            next_rev,
        ))
    }

    fn apply_checkpoint(
        &mut self,
        _drained_slots: u64,
        drained_bytes: u64,
        next_rev: model::ChunkId,
    ) {
        self.intent.value.refunded.bytes = self
            .intent
            .value
            .refunded
            .bytes
            .saturating_add(drained_bytes);
        self.intent.rev = next_rev;
    }

    fn finalize_actions(&self) -> S3Result<Vec<TransactWriteAction>> {
        let mut changes = vec![TransactWriteAction::Delete {
            table_id: self.state.s3_tables.multipart,
            key: multipart_key(MP_PK_INTENT, self.record_key),
            condition: Some(rev_cond(self.intent.rev)),
        }];
        if !self.intent.value.published {
            let mut next_upload = self.upload.value.clone();
            next_upload.inflight = None;
            next_upload.sequence = next_upload
                .sequence
                .checked_add(1)
                .ok_or_else(|| s3s::s3_error!(InternalError))?;
            let ttl = upload_ttl_secs(&next_upload, self.state);
            let (upload_item, _) = build_upload_item(&next_upload, ttl)?;
            changes.push(TransactWriteAction::Put {
                table_id: self.state.s3_tables.uploads,
                item: upload_item,
                condition: Some(rev_cond(self.upload.rev)),
            });
        }
        Ok(changes)
    }

    fn reload(&mut self) -> S3Result<bool> {
        let Some(intent) = load_intent(self.state, self.record_key)? else {
            return Ok(false);
        };
        let Some((upload, total_refund)) =
            prepare_intent_state(self.state, self.record_key, &intent)?
        else {
            return Ok(false);
        };
        self.intent = intent;
        self.upload = upload;
        self.total_refund = total_refund;
        Ok(true)
    }
}

pub(super) fn validate_reap_part(
    state: &crate::server::State,
    upload: &Upload,
    part: &PartRecord,
) -> S3Result<u64> {
    if part.dataset != upload.dataset
        || part.part.version != 1
        || !(1..=10000).contains(&part.part.number)
        || part.part.bytes > state.config.limits.max_object_bytes
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let total_refund = part
        .part
        .bytes
        .checked_add(PART_CHARGE)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    if part.refunded.slots != 0 || part.refunded.bytes > total_refund {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart part refund progress"
        ));
    }
    Ok(total_refund)
}

pub(super) struct PartRefundTarget<'a> {
    pub(super) state: &'a crate::server::State,
    pub(super) upload: &'a Upload,
    pub(super) part: Loaded<PartRecord>,
    pub(super) total_refund: u64,
}

impl RefundTarget for PartRefundTarget<'_> {
    fn remaining(&self) -> (u64, u64) {
        (0, self.total_refund - self.part.value.refunded.bytes)
    }

    fn finalize_action_count(&self) -> usize {
        1
    }

    fn checkpoint_action(
        &self,
        drained_slots: u64,
        drained_bytes: u64,
    ) -> S3Result<(TransactWriteAction, model::ChunkId)> {
        debug_assert_eq!(drained_slots, 0);
        let mut next = self.part.value.clone();
        next.refunded.bytes = next.refunded.bytes.saturating_add(drained_bytes);
        let ttl = upload_ttl_secs(self.upload, self.state);
        let (item, next_rev) = build_part_item(&self.upload.id, &next, ttl)?;
        Ok((
            TransactWriteAction::Put {
                table_id: self.state.s3_tables.parts,
                item,
                condition: Some(rev_cond(self.part.rev)),
            },
            next_rev,
        ))
    }

    fn apply_checkpoint(
        &mut self,
        _drained_slots: u64,
        drained_bytes: u64,
        next_rev: model::ChunkId,
    ) {
        self.part.value.refunded.bytes =
            self.part.value.refunded.bytes.saturating_add(drained_bytes);
        self.part.rev = next_rev;
    }

    fn finalize_actions(&self) -> S3Result<Vec<TransactWriteAction>> {
        Ok(vec![TransactWriteAction::Delete {
            table_id: self.state.s3_tables.parts,
            key: part_table_key(&self.upload.id, self.part.value.part.number),
            condition: Some(rev_cond(self.part.rev)),
        }])
    }

    fn reload(&mut self) -> S3Result<bool> {
        let Some(part) =
            load_part_by_number(self.state, &self.upload.id, self.part.value.part.number)?
        else {
            return Ok(false);
        };
        let total_refund = validate_reap_part(self.state, self.upload, &part.value)?;
        self.part = part;
        self.total_refund = total_refund;
        Ok(true)
    }
}

pub(super) fn validate_aborting_upload_refund(upload: &Upload) -> S3Result<()> {
    if !matches!(upload.phase, Phase::Aborting)
        || upload.refunded.slots > 1
        || upload.refunded.bytes > SESSION_CHARGE
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart upload refund progress"
        ));
    }
    Ok(())
}

pub(super) struct UploadRefundTarget<'a> {
    pub(super) state: &'a crate::server::State,
    pub(super) upload: Loaded<Upload>,
}

impl RefundTarget for UploadRefundTarget<'_> {
    fn remaining(&self) -> (u64, u64) {
        (
            1 - self.upload.value.refunded.slots,
            SESSION_CHARGE - self.upload.value.refunded.bytes,
        )
    }

    fn finalize_action_count(&self) -> usize {
        3
    }

    fn checkpoint_action(
        &self,
        drained_slots: u64,
        drained_bytes: u64,
    ) -> S3Result<(TransactWriteAction, model::ChunkId)> {
        let mut next = self.upload.value.clone();
        next.refunded.slots = next.refunded.slots.saturating_add(drained_slots);
        next.refunded.bytes = next.refunded.bytes.saturating_add(drained_bytes);
        let ttl = upload_ttl_secs(&next, self.state);
        let (item, next_rev) = build_upload_item(&next, ttl)?;
        Ok((
            TransactWriteAction::Put {
                table_id: self.state.s3_tables.uploads,
                item,
                condition: Some(rev_cond(self.upload.rev)),
            },
            next_rev,
        ))
    }

    fn apply_checkpoint(
        &mut self,
        drained_slots: u64,
        drained_bytes: u64,
        next_rev: model::ChunkId,
    ) {
        self.upload.value.refunded.slots = self
            .upload
            .value
            .refunded
            .slots
            .saturating_add(drained_slots);
        self.upload.value.refunded.bytes = self
            .upload
            .value
            .refunded
            .bytes
            .saturating_add(drained_bytes);
        self.upload.rev = next_rev;
    }

    fn finalize_actions(&self) -> S3Result<Vec<TransactWriteAction>> {
        Ok(vec![
            TransactWriteAction::Delete {
                table_id: self.state.s3_tables.uploads,
                key: upload_table_key(&self.upload.value.id),
                condition: Some(rev_cond(self.upload.rev)),
            },
            TransactWriteAction::Delete {
                table_id: self.state.s3_tables.multipart,
                key: multipart_key(MP_PK_TTL, &ttl_sk(&self.upload.value)),
                condition: None,
            },
            TransactWriteAction::Delete {
                table_id: self.state.s3_tables.multipart,
                key: multipart_key(MP_PK_GC, &self.upload.value.id),
                condition: None,
            },
        ])
    }

    fn reload(&mut self) -> S3Result<bool> {
        let Some(upload) = load_upload_raw(self.state, &self.upload.value.id)? else {
            return Ok(false);
        };
        validate_aborting_upload_refund(&upload.value)?;
        self.upload = upload;
        Ok(true)
    }
}
