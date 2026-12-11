//! `_gamja.function.invocations` TTL table persistence over `PlatformTableClient`.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use contracts::table::{
    AttributeValue, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS,
    QueryReq, TableKey, TransactWriteAction, TransactWriteReq,
    platform_specs::FUNCTION_INVOCATIONS_TTL_ATTR,
};
use parking_lot::{Condvar, Mutex};
use tokio::sync::Notify;

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{not_found, retry_item_lock},
    service_error,
};
use crate::{
    FunctionResult,
    invocations::InvocationRecordStore,
    ports::Page,
    record::{InvocationRecord, InvocationSource, InvocationStatus},
};

const PK_ATTR: &str = "pk";
const SK_ATTR: &str = "sk";
const STATUS_ATTR: &str = "status";
const ATTEMPTS_ATTR: &str = "attempts";
const DURATION_MS_ATTR: &str = "duration_ms";
const SOURCE_ATTR: &str = "source";
const ERROR_TYPE_ATTR: &str = "error_type";
const PAYLOAD_DIGEST_ATTR: &str = "payload_digest";
pub(super) const FUNCTION_INSTANCE_ID_ATTR: &str = "instance_id";
/// Maximum single-table delete batches per `purge_invocation_partition` pass (`10 * 100 = 1_000` rows).
const MAX_PURGE_BATCHES_PER_PASS: usize = 10;

/// Tracks active `tokio::task::spawn_blocking` invocation persistence calls so shutdown and
/// synchronous `Drop` (including on `current_thread` runtimes) can deterministically wait for
/// blocking threads to release their cloned `PlatformFunctionMetadataStore` handles.
#[derive(Default)]
pub(super) struct InFlightBlockingGate {
    active: Mutex<usize>,
    cv: Condvar,
    notify: Notify,
}

pub(super) struct InFlightBlockingGuard {
    gate: Arc<InFlightBlockingGate>,
}

impl InFlightBlockingGate {
    pub(super) fn enter(self: &Arc<Self>) -> InFlightBlockingGuard {
        let mut active = self.active.lock();
        *active += 1;
        InFlightBlockingGuard {
            gate: Arc::clone(self),
        }
    }

    pub(super) fn wait_blocking(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut active = self.active.lock();
        while *active > 0 {
            if self.cv.wait_until(&mut active, deadline).timed_out() {
                break;
            }
        }
    }

    pub(super) async fn wait_async(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if *self.active.lock() == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for InFlightBlockingGuard {
    fn drop(&mut self) {
        let mut active = self.gate.active.lock();
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.gate.cv.notify_all();
            self.gate.notify.notify_waiters();
        }
    }
}

pub(super) fn invocation_pk(namespace: &str, function_name: &str, instance_id: &str) -> String {
    format!("{namespace}/{function_name}/{instance_id}")
}

pub(super) fn invocation_sk(started_ms: u64, request_id: &str) -> String {
    format!("{started_ms:013}#{request_id}")
}

fn encode_record(record: &InvocationRecord) -> Item {
    let mut item: Item = BTreeMap::new();
    item.insert(
        PK_ATTR.into(),
        AttributeValue::S(invocation_pk(
            &record.namespace,
            &record.function_name,
            &record.function_instance_id,
        )),
    );
    item.insert(
        SK_ATTR.into(),
        AttributeValue::S(invocation_sk(record.started_ms, &record.request_id)),
    );
    item.insert(
        STATUS_ATTR.into(),
        AttributeValue::S(record.status.as_str().into()),
    );
    item.insert(
        ATTEMPTS_ATTR.into(),
        AttributeValue::N(record.attempts.to_string()),
    );
    item.insert(
        DURATION_MS_ATTR.into(),
        AttributeValue::N(record.duration_ms.to_string()),
    );
    item.insert(
        SOURCE_ATTR.into(),
        AttributeValue::S(record.source.encode_attr()),
    );
    if let Some(err_type) = &record.error_type {
        item.insert(ERROR_TYPE_ATTR.into(), AttributeValue::S(err_type.clone()));
    }
    item.insert(
        PAYLOAD_DIGEST_ATTR.into(),
        AttributeValue::S(record.payload_digest.clone()),
    );
    item.insert(
        FUNCTION_INVOCATIONS_TTL_ATTR.into(),
        AttributeValue::N(record.ttl.to_string()),
    );
    item
}

fn decode_record(item: &Item) -> FunctionResult<InvocationRecord> {
    let get_s = |k: &str| -> FunctionResult<&str> {
        match item.get(k) {
            Some(AttributeValue::S(s)) => Ok(s.as_str()),
            _ => Err(service_error(format!("missing string attribute '{k}'"))),
        }
    };
    let get_u64 = |k: &str| -> FunctionResult<u64> {
        match item.get(k) {
            Some(AttributeValue::N(n)) => n
                .parse::<u64>()
                .map_err(|e| service_error(format!("invalid numeric attribute '{k}': {e}"))),
            _ => Err(service_error(format!("missing numeric attribute '{k}'"))),
        }
    };
    let pk = get_s(PK_ATTR)?;
    let mut parts = pk.splitn(3, '/');
    let (Some(namespace), Some(function_name), Some(function_instance_id)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(service_error("malformed invocation pk"));
    };
    let sk = get_s(SK_ATTR)?;
    let (started_raw, request_id) = sk
        .split_once('#')
        .ok_or_else(|| service_error("malformed invocation sk"))?;
    let started_ms = started_raw
        .parse::<u64>()
        .map_err(|e| service_error(format!("invalid invocation started_ms: {e}")))?;
    let status = InvocationStatus::parse(get_s(STATUS_ATTR)?)
        .ok_or_else(|| service_error("unknown invocation status"))?;
    let attempts = get_u64(ATTEMPTS_ATTR)? as u32;
    let duration_ms = get_u64(DURATION_MS_ATTR)?;
    let source = InvocationSource::decode_attr(get_s(SOURCE_ATTR)?)
        .ok_or_else(|| service_error("unknown invocation source"))?;
    let error_type = match item.get(ERROR_TYPE_ATTR) {
        Some(AttributeValue::S(s)) => Some(s.clone()),
        _ => None,
    };
    let payload_digest = get_s(PAYLOAD_DIGEST_ATTR)?.to_owned();
    let ttl = get_u64(FUNCTION_INVOCATIONS_TTL_ATTR)?;
    Ok(InvocationRecord {
        namespace: namespace.to_owned(),
        function_name: function_name.to_owned(),
        function_instance_id: function_instance_id.to_owned(),
        started_ms,
        request_id: request_id.to_owned(),
        status,
        attempts,
        duration_ms,
        source,
        error_type,
        payload_digest,
        ttl,
    })
}

impl PlatformFunctionMetadataStore {
    pub(super) fn page_invocation_keys(
        &self,
        pk: &str,
        max_items: usize,
    ) -> FunctionResult<Page<TableKey>> {
        let mut query = QueryReq {
            table_id: self.invocations_table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: [("#pk".into(), PK_ATTR.into())].into(),
                expr_attr_values: [(":pk".into(), AttributeValue::S(pk.to_owned()))].into(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            scan_index_forward: true,
            limit: max_items.saturating_add(1).clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
            consistent_read: true,
        };
        let mut items = Vec::new();
        loop {
            let page = self.client.tables().query(&query).map_err(service_error)?;
            for item in page.items {
                let Some(AttributeValue::S(sk)) = item.get(SK_ATTR) else {
                    return Err(service_error("missing invocation sort key"));
                };
                if items.len() == max_items {
                    return Ok(Page {
                        items,
                        has_more: true,
                    });
                }
                items.push(TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: Some(KeyScalar::String(sk.clone())),
                });
            }
            match page.last_evaluated_key {
                Some(last_key) => query.exclusive_start_key = Some(last_key),
                None => {
                    return Ok(Page {
                        items,
                        has_more: false,
                    });
                }
            }
        }
    }

    pub(super) fn put_invocation_record_sync(
        &self,
        record: InvocationRecord,
    ) -> FunctionResult<()> {
        if record.function_instance_id.is_empty() {
            return Err(not_found("Function", &record.function_name));
        }
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let item = encode_record(&record);
        let committed = self.transact(
            vec![TransactWriteAction::Put {
                table_id: self.invocations_table_id,
                item,
                condition: None,
            }],
            self.functions.check_attr_eq(
                key.parent(self),
                FUNCTION_INSTANCE_ID_ATTR,
                &record.function_instance_id,
            ),
        )?;
        if committed {
            Ok(())
        } else {
            Err(not_found("Function", &record.function_name))
        }
    }

    /// Delete up to `MAX_PURGE_BATCHES_PER_PASS * MAX_TRANSACT_WRITE_ITEMS` invocation rows in
    /// `partition` via single-table transactions. Returns `Ok(true)` if more rows remain.
    pub(super) fn purge_invocation_partition_sync(&self, partition: &str) -> FunctionResult<bool> {
        for _ in 0..MAX_PURGE_BATCHES_PER_PASS {
            let page = self.page_invocation_keys(partition, MAX_TRANSACT_WRITE_ITEMS)?;
            if page.items.is_empty() {
                return Ok(false);
            }
            let items: Vec<TransactWriteAction> = page
                .items
                .into_iter()
                .map(|key| TransactWriteAction::Delete {
                    table_id: self.invocations_table_id,
                    key,
                    condition: None,
                })
                .collect();
            let req = TransactWriteReq {
                client_request_token: None,
                items,
            };
            retry_item_lock(|| self.client.tables().transact_write(&req))?;
            if !page.has_more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn spawn_put_invocation_record(
        &self,
        record: InvocationRecord,
    ) -> impl Future<Output = FunctionResult<()>> + Send + 'static {
        let guard = self.invocation_write_gate.enter();
        let store = self.clone();
        let handle = tokio::task::spawn_blocking(move || {
            // `_guard` is declared before `store` so `store` (holding backing table/device
            // handles) is guaranteed to drop BEFORE `_guard` notifies shutdown/Drop waiters,
            // even on panic.
            let _guard = guard;
            let store = store;
            store.put_invocation_record_sync(record)
        });
        async move { handle.await.map_err(service_error)? }
    }
}

#[async_trait]
impl InvocationRecordStore for PlatformFunctionMetadataStore {
    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()> {
        self.spawn_put_invocation_record(record).await
    }

    fn begin_put_invocation_record(
        self: Arc<Self>,
        record: InvocationRecord,
    ) -> Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'static>> {
        let fut = self.spawn_put_invocation_record(record);
        drop(self);
        Box::pin(fut)
    }

    async fn list_invocation_records(
        &self,
        namespace: &str,
        function_name: &str,
        limit: usize,
    ) -> FunctionResult<Vec<InvocationRecord>> {
        let ns = namespace.to_owned();
        let name = function_name.to_owned();
        self.blocking(move |store| {
            let key = FunctionKey::new(&ns, &name);
            let Some(parent) = store
                .functions
                .read::<crate::record::FunctionRecord>(&store.client, key.parent(&store))?
            else {
                return Ok(Vec::new());
            };
            let pk = invocation_pk(&ns, &name, &parent.record.instance_id);
            let page = store
                .client
                .tables()
                .query(&QueryReq {
                    table_id: store.invocations_table_id,
                    index_name: None,
                    key_condition: KeyCondition {
                        expression: "#pk = :pk".into(),
                        expr_attr_names: [("#pk".into(), PK_ATTR.into())].into(),
                        expr_attr_values: [(":pk".into(), AttributeValue::S(pk))].into(),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                    scan_index_forward: true,
                    limit: limit.clamp(1, 500),
                    exclusive_start_key: None,
                    consistent_read: true,
                })
                .map_err(service_error)?;
            page.items.iter().map(decode_record).collect()
        })
        .await
    }

    async fn wait_in_flight(&self) {
        self.invocation_write_gate.wait_async().await;
    }

    fn wait_in_flight_blocking(&self, timeout: Duration) {
        self.invocation_write_gate.wait_blocking(timeout);
    }
}
