//! `_gamja.function.invocations` TTL table persistence over `PlatformTableClient`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use async_trait::async_trait;
use contracts::table::{
    AttributeValue, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT, QueryReq, TableKey,
    TransactWriteAction, platform_specs::FUNCTION_INVOCATIONS_TTL_ATTR,
};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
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

pub(super) fn invocation_pk(namespace: &str, function_name: &str) -> String {
    format!("{namespace}/{function_name}")
}

pub(super) fn invocation_sk(started_ms: u64, request_id: &str) -> String {
    format!("{started_ms:013}#{request_id}")
}

fn encode_record(record: &InvocationRecord) -> Item {
    let mut item: Item = BTreeMap::new();
    item.insert(
        PK_ATTR.into(),
        AttributeValue::S(invocation_pk(&record.namespace, &record.function_name)),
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
    let (namespace, function_name) = pk
        .split_once('/')
        .ok_or_else(|| service_error("malformed invocation pk"))?;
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
}

#[async_trait]
impl InvocationRecordStore for PlatformFunctionMetadataStore {
    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()> {
        self.blocking(move |store| {
            let key = FunctionKey::new(&record.namespace, &record.function_name);
            let item = encode_record(&record);
            let committed = store.transact(
                vec![TransactWriteAction::Put {
                    table_id: store.invocations_table_id,
                    item,
                    condition: None,
                }],
                store.functions.check_exists(key.parent(&store)),
            )?;
            if committed {
                Ok(())
            } else {
                Err(not_found("Function", &record.function_name))
            }
        })
        .await
    }

    async fn list_invocation_records(
        &self,
        namespace: &str,
        function_name: &str,
        limit: usize,
    ) -> FunctionResult<Vec<InvocationRecord>> {
        let pk = invocation_pk(namespace, function_name);
        self.blocking(move |store| {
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
}
