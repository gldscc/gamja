//! Atomic schedule checkpoint and pending dispatch persistence.

use super::{EsmRow, PlatformFunctionMetadataStore, retry_item_lock};
use crate::{
    FunctionResult,
    esm::{
        EventSource, EventSourceMappingRecord, EventSourceMappingState,
        schedule::{PendingScheduleDispatch, ScheduleSlotStore},
    },
};
use async_trait::async_trait;
use contracts::table::{DeleteItemReq, ReturnValues, TransactWriteAction, TransactWriteReq};

fn holds_schedule_lease(row: &EsmRow, owner: &str, now_ms: u64) -> bool {
    row.row.record.state == EventSourceMappingState::Enabled
        && row.lease.owner.as_deref() == Some(owner)
        && row.lease.expires_at_ms > now_ms
}

#[async_trait]
impl ScheduleSlotStore for PlatformFunctionMetadataStore {
    async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        pending: &PendingScheduleDispatch,
    ) -> FunctionResult<bool> {
        let EventSource::Schedule(expected) = &mapping.source else {
            return Ok(false);
        };
        let (namespace, uuid, revision, owner, checkpoint, pending) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            mapping.revision_id.clone(),
            owner.to_owned(),
            expected.last_fired_ms,
            pending.clone(),
        );
        self.blocking(move |store| {
            let Some(mut old) = store.read_esm_row(&namespace, &uuid)? else {
                return Ok(false);
            };
            if !holds_schedule_lease(&old, &owner, pending.claimed_at_ms)
                || old.row.record.revision_id != revision
            {
                return Ok(false);
            }
            let EventSource::Schedule(current) = &mut old.row.record.source else {
                return Ok(false);
            };
            if current.last_fired_ms != checkpoint
                || pending.slot_ms <= checkpoint
                || pending.slot_ms > pending.claimed_at_ms
            {
                return Ok(false);
            }
            current.last_fired_ms = pending.slot_ms;
            let dispatches = &store.schedule_dispatches;
            let req = TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::Put {
                        table_id: store.event_source_mappings.id,
                        item: store.esm_item(&old.row.record, &old.lease)?,
                        condition: Some(old.row.cas(&revision)),
                    },
                    TransactWriteAction::Put {
                        table_id: dispatches.id,
                        item: dispatches.item(
                            dispatches.key(&namespace, &uuid),
                            &pending,
                            &pending.slot_ms.to_string(),
                        )?,
                        condition: Some(dispatches.existence(false)),
                    },
                ],
            };
            retry_item_lock(|| store.client.tables().transact_write(&req))
        })
        .await
    }

    async fn pending_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        now_ms: u64,
    ) -> FunctionResult<Option<PendingScheduleDispatch>> {
        let (namespace, uuid, owner) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            owner.to_owned(),
        );
        self.blocking(move |store| {
            let dispatches = &store.schedule_dispatches;
            let Some(pending) = dispatches.read::<PendingScheduleDispatch>(
                &store.client,
                dispatches.key(&namespace, &uuid),
            )?
            else {
                return Ok(None);
            };
            let leased = store.read_esm_row(&namespace, &uuid)?.is_some_and(|row| {
                holds_schedule_lease(&row, &owner, now_ms)
                    && matches!(row.row.record.source, EventSource::Schedule(schedule)
                        if schedule.last_fired_ms == pending.record.slot_ms)
            });
            Ok(leased.then_some(pending.record))
        })
        .await
    }

    async fn complete_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        slot_ms: u64,
    ) -> FunctionResult<bool> {
        let (namespace, uuid) = (mapping.namespace.clone(), mapping.uuid.clone());
        self.blocking(move |store| {
            let dispatches = &store.schedule_dispatches;
            let key = dispatches.key(&namespace, &uuid);
            let Some(pending) =
                dispatches.read::<PendingScheduleDispatch>(&store.client, key.clone())?
            else {
                return Ok(false);
            };
            if pending.record.slot_ms != slot_ms {
                return Ok(false);
            }
            let req = DeleteItemReq {
                table_id: dispatches.id,
                key,
                condition: Some(pending.cas(&slot_ms.to_string())),
                return_values: ReturnValues::None,
            };
            retry_item_lock(|| store.client.tables().delete_item(&req))
        })
        .await
    }
}
