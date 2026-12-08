//! Durable `_gamja.function.event_source_mappings` metadata and multi-replica lease store.
#![forbid(unsafe_code)]

use async_trait::async_trait;
use contracts::table::{
    AttributeValue, DeleteItemReq, GetItemReq, Item, KeyCondition, PutItemReq, QueryReq,
    ReturnValues, TransactWriteAction, platform_specs::ESM_BY_POLL_STATE_INDEX,
};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{Row, decode, not_found, retry_item_lock},
    service_error,
};
use crate::{
    FunctionError, FunctionResult,
    esm::record::{
        EsmLease, EventSourceMappingRecord, EventSourceMappingState, LeasedEventSourceMapping,
    },
    ports::{EsmLeaseRequest, EsmListQuery, EventSourceMappingStore, Page},
};

const POLL_STATE_ATTR: &str = "poll_state";
const LEASE_OWNER_ATTR: &str = "lease_owner";
const LEASE_EXPIRES_ATTR: &str = "lease_expires_at_ms";
const MAX_QUERY_LIMIT: usize = 512;

struct EsmRow {
    row: Row<EventSourceMappingRecord>,
    lease: EsmLease,
}

fn decode_esm_row(item: Item) -> FunctionResult<EsmRow> {
    let owner = match item.get(LEASE_OWNER_ATTR) {
        Some(AttributeValue::S(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    let expires_at_ms = match item.get(LEASE_EXPIRES_ATTR) {
        Some(AttributeValue::N(n)) => n.parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let row = decode::<EventSourceMappingRecord>(item)?;
    Ok(EsmRow {
        row,
        lease: EsmLease {
            owner,
            expires_at_ms,
        },
    })
}

fn matches_filter(record: &EventSourceMappingRecord, query: &EsmListQuery<'_>) -> bool {
    if let Some(src) = query.event_source_arn
        && record.event_source_arn != src
    {
        return false;
    }
    if let Some(arn) = query.function_arn
        && record.function_arn != arn
    {
        return false;
    }
    if let Some(name) = query.function_name
        && record.function_name != name
    {
        return false;
    }
    true
}

impl PlatformFunctionMetadataStore {
    fn esm_item(
        &self,
        record: &EventSourceMappingRecord,
        lease: &EsmLease,
    ) -> FunctionResult<Item> {
        let key = self
            .event_source_mappings
            .key(&record.namespace, &record.uuid);
        let mut item = self
            .event_source_mappings
            .item(key, record, &record.revision_id)?;
        item.insert(
            POLL_STATE_ATTR.into(),
            AttributeValue::S(record.state.as_str().into()),
        );
        item.insert(
            LEASE_OWNER_ATTR.into(),
            AttributeValue::S(lease.owner.clone().unwrap_or_default()),
        );
        item.insert(
            LEASE_EXPIRES_ATTR.into(),
            AttributeValue::N(lease.expires_at_ms.to_string()),
        );
        Ok(item)
    }

    fn read_esm_row(&self, namespace: &str, uuid: &str) -> FunctionResult<Option<EsmRow>> {
        let key = self.event_source_mappings.key(namespace, uuid);
        self.client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.event_source_mappings.id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map_err(service_error)?
            .item
            .map(decode_esm_row)
            .transpose()
    }

    fn has_duplicate_active_esm(
        &self,
        namespace: &str,
        event_source_arn: &str,
        function_arn: &str,
        exclude_uuid: Option<&str>,
    ) -> FunctionResult<bool> {
        let mut marker: Option<String> = None;
        loop {
            let page = self
                .event_source_mappings
                .page::<EventSourceMappingRecord>(
                    &self.client,
                    namespace,
                    marker.as_deref(),
                    100,
                    |r| {
                        r.state != EventSourceMappingState::Deleting
                            && r.event_source_arn == event_source_arn
                            && r.function_arn == function_arn
                            && exclude_uuid.is_none_or(|ex| r.uuid != ex)
                    },
                )?;
            if !page.items.is_empty() {
                return Ok(true);
            }
            if !page.has_more {
                return Ok(false);
            }
            marker = page.items.last().map(|r| r.uuid.clone());
            if marker.is_none() {
                return Ok(false);
            }
        }
    }

    fn create_esm_sync(
        &self,
        record: &EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let fn_key = FunctionKey::new(&record.namespace, &record.function_name);
        self.retry(|| {
            let parent = self.require_function(&fn_key)?;
            if self.has_duplicate_active_esm(
                &record.namespace,
                &record.event_source_arn,
                &record.function_arn,
                None,
            )? {
                return Err(FunctionError::ResourceConflict(format!(
                    "An event source mapping already exists for {} and {}",
                    record.event_source_arn, record.function_arn
                )));
            }
            let actions = vec![TransactWriteAction::Put {
                table_id: self.event_source_mappings.id,
                item: self.esm_item(record, &EsmLease::default())?,
                condition: Some(self.event_source_mappings.existence(false)),
            }];
            let parent = self.replace_parent(&fn_key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then(|| record.clone()))
        })
    }

    fn update_esm_sync(
        &self,
        record: &EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let old = self
            .read_esm_row(&record.namespace, &record.uuid)?
            .ok_or_else(|| not_found("EventSourceMapping", &record.uuid))?;
        old.row.record.check_revision(expected_revision_id)?;
        if record.function_arn != old.row.record.function_arn
            && self.has_duplicate_active_esm(
                &record.namespace,
                &record.event_source_arn,
                &record.function_arn,
                Some(&record.uuid),
            )?
        {
            return Err(FunctionError::ResourceConflict(format!(
                "An event source mapping already exists for {} and {}",
                record.event_source_arn, record.function_arn
            )));
        }
        let lease = if record.state == EventSourceMappingState::Enabled {
            old.lease
        } else {
            EsmLease::default()
        };
        let item = self.esm_item(record, &lease)?;
        let req = PutItemReq {
            table_id: self.event_source_mappings.id,
            item,
            condition: Some(old.row.cas(expected_revision_id)),
            return_values: ReturnValues::None,
        };
        if retry_item_lock(|| self.client.tables().put_item(&req))? {
            Ok(record.clone())
        } else {
            Err(FunctionError::PreconditionFailed(
                "The Revision Id provided does not match the latest Revision Id".into(),
            ))
        }
    }

    fn delete_esm_sync(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let key = self.event_source_mappings.key(namespace, uuid);
        self.retry(|| {
            let old = self
                .read_esm_row(namespace, uuid)?
                .ok_or_else(|| not_found("EventSourceMapping", uuid))?;
            let req = DeleteItemReq {
                table_id: self.event_source_mappings.id,
                key: key.clone(),
                condition: Some(old.row.cas(&old.row.record.revision_id)),
                return_values: ReturnValues::None,
            };
            Ok(retry_item_lock(|| self.client.tables().delete_item(&req))?
                .then_some(old.row.record))
        })
    }

    fn list_enabled_esms_sync(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let mut key_condition = KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: [("#pk".into(), POLL_STATE_ATTR.into())].into(),
            expr_attr_values: [(
                ":pk".into(),
                AttributeValue::S(EventSourceMappingState::Enabled.as_str().into()),
            )]
            .into(),
        };
        if let Some(marker) = marker {
            key_condition.expression.push_str(" AND #sk > :marker");
            key_condition
                .expr_attr_names
                .insert("#sk".into(), "uuid".into());
            key_condition
                .expr_attr_values
                .insert(":marker".into(), AttributeValue::S(marker.into()));
        }
        let mut query = QueryReq {
            table_id: self.event_source_mappings.id,
            key_condition,
            index_name: Some(ESM_BY_POLL_STATE_INDEX.into()),
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: false,
            scan_index_forward: true,
            limit: max_items.saturating_add(1).clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        };
        let mut items = Vec::new();
        loop {
            let page = self.client.tables().query(&query).map_err(service_error)?;
            for item in page.items {
                let decoded = decode_esm_row(item)?;
                if decoded.row.record.state != EventSourceMappingState::Enabled {
                    continue;
                }
                if items.len() == max_items {
                    return Ok(Page {
                        items,
                        has_more: true,
                    });
                }
                items.push(LeasedEventSourceMapping {
                    record: decoded.row.record,
                    lease: decoded.lease,
                });
            }
            let Some(cursor) = page.last_evaluated_key else {
                return Ok(Page {
                    items,
                    has_more: false,
                });
            };
            query.exclusive_start_key = Some(cursor);
        }
    }

    fn acquire_or_renew_lease_sync(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        self.retry(|| {
            let Some(old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(None));
            };
            if old.row.record.state != EventSourceMappingState::Enabled {
                return Ok(Some(None));
            }
            if !old.lease.is_available_for(owner, now_ms) {
                return Ok(Some(None));
            }
            let next_lease = EsmLease {
                owner: Some(owner.to_owned()),
                expires_at_ms: now_ms.saturating_add(ttl_ms),
            };
            let req = PutItemReq {
                table_id: self.event_source_mappings.id,
                item: self.esm_item(&old.row.record, &next_lease)?,
                condition: Some(old.row.cas(&old.row.record.revision_id)),
                return_values: ReturnValues::None,
            };
            Ok(retry_item_lock(|| self.client.tables().put_item(&req))?
                .then_some(Some(old.row.record)))
        })
    }

    fn release_lease_sync(&self, namespace: &str, uuid: &str, owner: &str) -> FunctionResult<()> {
        self.retry(|| {
            let Some(old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(()));
            };
            if old.lease.owner.as_deref() != Some(owner) {
                return Ok(Some(()));
            }
            let req = PutItemReq {
                table_id: self.event_source_mappings.id,
                item: self.esm_item(&old.row.record, &EsmLease::default())?,
                condition: Some(old.row.cas(&old.row.record.revision_id)),
                return_values: ReturnValues::None,
            };
            Ok(retry_item_lock(|| self.client.tables().put_item(&req))?.then_some(()))
        })
    }

    fn update_processing_result_sync(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        self.retry(|| {
            let Some(old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(()));
            };
            if old.row.record.last_processing_result == result {
                return Ok(Some(()));
            }
            let mut updated = old.row.record.clone();
            updated.last_processing_result = result.to_owned();
            updated.last_modified_ms = now_ms;
            let req = PutItemReq {
                table_id: self.event_source_mappings.id,
                item: self.esm_item(&updated, &old.lease)?,
                condition: Some(old.row.cas(&old.row.record.revision_id)),
                return_values: ReturnValues::None,
            };
            Ok(retry_item_lock(|| self.client.tables().put_item(&req))?.then_some(()))
        })
    }
}

#[async_trait]
impl EventSourceMappingStore for PlatformFunctionMetadataStore {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.blocking(move |store| store.create_esm_sync(&record))
            .await
    }

    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        self.blocking(move |store| Ok(store.read_esm_row(&ns, &uuid)?.map(|r| r.row.record)))
            .await
    }

    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| store.update_esm_sync(&record, &expected))
            .await
    }

    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        self.blocking(move |store| store.delete_esm_sync(&ns, &uuid))
            .await
    }

    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        let ns = query.namespace.to_owned();
        let src = query.event_source_arn.map(str::to_owned);
        let fn_arn = query.function_arn.map(str::to_owned);
        let fn_name = query.function_name.map(str::to_owned);
        let marker = query.marker.map(str::to_owned);
        let max_items = query.max_items;
        self.blocking(move |store| {
            let owned = EsmListQuery {
                namespace: &ns,
                event_source_arn: src.as_deref(),
                function_arn: fn_arn.as_deref(),
                function_name: fn_name.as_deref(),
                marker: marker.as_deref(),
                max_items,
            };
            store.event_source_mappings.page(
                &store.client,
                &ns,
                marker.as_deref(),
                max_items,
                |r| matches_filter(r, &owned),
            )
        })
        .await
    }

    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| store.list_enabled_esms_sync(marker.as_deref(), max_items))
            .await
    }

    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let ns = req.namespace.to_owned();
        let uuid = req.uuid.to_owned();
        let owner = req.owner.to_owned();
        let now_ms = req.now_ms;
        let ttl_ms = req.ttl_ms;
        self.blocking(move |store| {
            store.acquire_or_renew_lease_sync(&ns, &uuid, &owner, now_ms, ttl_ms)
        })
        .await
    }

    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        let owner = owner.to_owned();
        self.blocking(move |store| store.release_lease_sync(&ns, &uuid, &owner))
            .await
    }

    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        let result = result.to_owned();
        self.blocking(move |store| store.update_processing_result_sync(&ns, &uuid, &result, now_ms))
            .await
    }
}
