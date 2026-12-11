//! Schedule slot reservation on the leased ESM row.

use super::{PlatformFunctionMetadataStore, retry_item_lock};
use crate::{
    FunctionResult,
    esm::{
        EventSource, EventSourceMappingRecord, EventSourceMappingState, schedule::ScheduleSlotStore,
    },
};
use async_trait::async_trait;
use contracts::table::{PutItemReq, ReturnValues};

#[async_trait]
impl ScheduleSlotStore for PlatformFunctionMetadataStore {
    async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        slot_ms: u64,
        now_ms: u64,
    ) -> FunctionResult<bool> {
        let EventSource::Schedule(expected) = &mapping.source else {
            return Ok(false);
        };
        let (namespace, uuid, revision, owner, checkpoint) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            mapping.revision_id.clone(),
            owner.to_owned(),
            expected.last_fired_ms,
        );
        self.blocking(move |store| {
            let Some(mut old) = store.read_esm_row(&namespace, &uuid)? else {
                return Ok(false);
            };
            if old.row.record.state != EventSourceMappingState::Enabled
                || old.lease.owner.as_deref() != Some(owner.as_str())
                || old.lease.expires_at_ms <= now_ms
                || old.row.record.revision_id != revision
            {
                return Ok(false);
            }
            let EventSource::Schedule(current) = &mut old.row.record.source else {
                return Ok(false);
            };
            if current.last_fired_ms != checkpoint || slot_ms <= checkpoint || slot_ms > now_ms {
                return Ok(false);
            }
            current.last_fired_ms = slot_ms;
            let req = PutItemReq {
                table_id: store.event_source_mappings.id,
                item: store.esm_item(&old.row.record, &old.lease)?,
                condition: Some(old.row.cas(&revision)),
                return_values: ReturnValues::None,
            };
            retry_item_lock(|| store.client.tables().put_item(&req))
        })
        .await
    }
}
