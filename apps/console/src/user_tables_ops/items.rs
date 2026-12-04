//! User Table item get/query/scan/put/update/delete execution (with branch & `as_of_ms` routing).

use super::{
    DeleteUserTableItemRequest, PutUserTableItemRequest, TableItemsQueryRequest,
    TableItemsResponse, UpdateUserTableItemRequest, resolve_table,
};
use crate::user_table_codec::{
    client_for_key, decode_cursor, encode_cursor, item_to_json, json_to_item, json_to_table_key,
    parse_key_scalar_str,
};
use contracts::{
    StateStore,
    branch::BranchId,
    table::{
        AttributeType, BRANCH_STAGING_PREFIX, BRANCH_TABLE_STATE_NS, BranchTableRpcReq,
        BranchTableRpcResp, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
        MAX_QUERY_LIMIT, PartitionDirectorySnapshot, PutItemReq, QueryReq, ReturnValues, ScanReq,
        TableBranchContext, TableKey, TablePort, TableSchema, UpdateExpr, UpdateItemReq,
        validate_item,
    },
};
use model::{Error, Result};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};
use transport::{AgentPool, ControllerClient};

const INLINE_BRANCH_KEY_LIMIT: usize = 6 * 1024;
static BRANCH_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

struct QueryExecOpts<'a> {
    limit: usize,
    exclusive_start_key: Option<TableKey>,
    branch_ctx: Option<&'a TableBranchContext>,
}

/// Validate `(branch_name, as_of_ms)` and build an optional [`TableBranchContext`].
///
/// Fails closed immediately on any write request targeting a historical `as_of_ms` snapshot.
pub fn resolve_table_branch_context(
    branch_name: Option<&str>,
    as_of_ms: Option<u64>,
    is_write: bool,
) -> Result<Option<TableBranchContext>> {
    if is_write && as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate a read-only historical as_of_ms snapshot".into(),
        ));
    }
    let normalized_branch = match branch_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let id = BranchId::parse(raw)?;
            if id.is_main() {
                None
            } else {
                Some(id.as_str().to_owned())
            }
        }
        None => None,
    };
    if normalized_branch.is_none() && as_of_ms.is_none() {
        return Ok(None);
    }
    Ok(Some(TableBranchContext {
        branch_name: normalized_branch,
        as_of_ms,
    }))
}

fn send_branch_table_rpc(
    pool: &AgentPool,
    rpc_req: &BranchTableRpcReq,
) -> Result<BranchTableRpcResp> {
    let client = pool.state_client(BRANCH_TABLE_STATE_NS)?;
    let encoded = serde_json::to_string(rpc_req).map_err(Error::backend)?;
    let raw_bytes = if encoded.len() <= INLINE_BRANCH_KEY_LIMIT {
        client.load(&encoded)?
    } else {
        let stage_key = format!(
            "{BRANCH_STAGING_PREFIX}{}",
            BRANCH_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        client.save(&stage_key, encoded.as_bytes())?;
        client.load(&format!("staged:{stage_key}"))?
    };
    let bytes = raw_bytes
        .ok_or_else(|| Error::backend_message("empty response from branch table state handler"))?;
    let resp: BranchTableRpcResp = serde_json::from_slice(&bytes).map_err(Error::backend)?;
    if let BranchTableRpcResp::Err(err) = resp {
        return Err(err.into_model());
    }
    Ok(resp)
}

pub fn query_table_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: TableItemsQueryRequest,
) -> Result<TableItemsResponse> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, false)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let limit = crate::shared::http::parse_bounded_limit(
        req.limit,
        100,
        MAX_QUERY_LIMIT,
        "limit must be within 1..=1024",
    )?;
    let exclusive_start_key = req
        .cursor
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(decode_cursor)
        .transpose()?;
    let opts = QueryExecOpts {
        limit,
        exclusive_start_key,
        branch_ctx: branch_ctx.as_ref(),
    };

    match req.mode.as_str() {
        "get" => run_get_item(pool, dir.as_ref(), &schema, &req, opts.branch_ctx),
        "query" => run_query_items(pool, dir.as_ref(), &schema, &req, opts),
        "scan" => run_scan_items(pool, controller, dir.as_ref(), &schema, opts),
        _ => Err(Error::InvalidArgument(
            "query mode must be 'get', 'query', or 'scan'".into(),
        )),
    }
}

fn parse_required_pk(
    raw: Option<&str>,
    kind: AttributeType,
    msg: &'static str,
) -> Result<KeyScalar> {
    let pk_raw = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(msg.into()))?;
    parse_key_scalar_str(pk_raw, kind)
}

fn build_items_response(
    raw_items: Vec<Item>,
    last_evaluated_key: Option<TableKey>,
) -> Result<TableItemsResponse> {
    let items: Vec<Value> = raw_items.into_iter().map(item_to_json).collect();
    let count = items.len();
    let next_cursor = last_evaluated_key.as_ref().map(encode_cursor).transpose()?;
    Ok(TableItemsResponse {
        items,
        count,
        next_cursor,
    })
}

fn run_get_item(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
    branch_ctx: Option<&TableBranchContext>,
) -> Result<TableItemsResponse> {
    let pk = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "get mode requires pk",
    )?;
    let sk = match (&schema.key_schema.sort_key, req.sk.as_deref()) {
        (Some(sk_attr), Some(raw)) if !raw.trim().is_empty() => {
            Some(parse_key_scalar_str(raw.trim(), sk_attr.kind)?)
        }
        (Some(_), _) => return Err(Error::InvalidArgument("get mode requires sort key".into())),
        (None, _) => None,
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    let get_req = GetItemReq {
        table_id: schema.id,
        key: key.clone(),
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let resp = if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::GetItem {
                req: get_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::GetItem(r) => r,
            _ => {
                return Err(Error::backend_message("unexpected branch GetItem response"));
            }
        }
    } else {
        let client = client_for_key(pool, dir, schema.id, &key)?;
        client.get_item(&get_req)?
    };
    let items: Vec<Value> = resp.item.into_iter().map(item_to_json).collect();
    let count = items.len();
    Ok(TableItemsResponse {
        items,
        count,
        next_cursor: None,
    })
}

fn run_query_items(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
    opts: QueryExecOpts<'_>,
) -> Result<TableItemsResponse> {
    let pk_scalar = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "query mode requires pk",
    )?;
    let key_for_route = TableKey {
        pk: pk_scalar.clone(),
        sk: None,
    };
    let mut expr_attr_names = BTreeMap::new();
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_names.insert("#pk".into(), schema.key_schema.partition_key.name.clone());
    expr_attr_values.insert(":pk".into(), pk_scalar.to_attribute_value());
    let mut expression = "#pk = :pk".to_owned();
    if let (Some(sk_attr), Some(sk_raw)) = (
        &schema.key_schema.sort_key,
        req.sk.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let sk_scalar = parse_key_scalar_str(sk_raw, sk_attr.kind)?;
        expr_attr_names.insert("#sk".into(), sk_attr.name.clone());
        expr_attr_values.insert(":sk".into(), sk_scalar.to_attribute_value());
        expression.push_str(" AND #sk = :sk");
    }
    let query_req = QueryReq {
        table_id: schema.id,
        index_name: None,
        key_condition: KeyCondition {
            expression,
            expr_attr_names,
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: opts.limit,
        exclusive_start_key: opts.exclusive_start_key,
    };
    let resp = if let Some(ctx) = opts.branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::Query {
                req: query_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Query(r) => r,
            _ => return Err(Error::backend_message("unexpected branch Query response")),
        }
    } else {
        let client = client_for_key(pool, dir, schema.id, &key_for_route)?;
        client.query(&query_req)?
    };
    build_items_response(resp.items, resp.last_evaluated_key)
}

fn run_scan_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    opts: QueryExecOpts<'_>,
) -> Result<TableItemsResponse> {
    let scan_req = ScanReq {
        table_id: schema.id,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: opts.limit,
        exclusive_start_key: opts.exclusive_start_key,
    };
    let resp = if let Some(ctx) = opts.branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::Scan {
                req: scan_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Scan(r) => r,
            _ => return Err(Error::backend_message("unexpected branch Scan response")),
        }
    } else {
        let mut pooled = pool.pooled_table().with_cache_capacity(1);
        if let Some(ctrl) = controller {
            pooled = pooled.with_controller(ctrl.clone());
        }
        pooled.put_cached_schema(schema.clone())?;
        if let Some(snapshot) = dir {
            pooled.put_cached_directory(snapshot.clone())?;
        }
        pooled.scan(&scan_req)?
    };
    build_items_response(resp.items, resp.last_evaluated_key)
}

pub fn put_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: PutUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let item = json_to_item(&req.item, &schema)?;
    validate_item(&item)?;
    let key = TableKey::from_item(&item, &schema.key_schema)?;
    let put_req = PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(pool, &BranchTableRpcReq::PutItem { req: put_req, ctx })? {
            BranchTableRpcResp::PutItem(_) => {}
            _ => {
                return Err(Error::backend_message("unexpected branch PutItem response"));
            }
        }
    } else {
        let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
        client.put_item(&put_req)?;
    }
    Ok(serde_json::json!({ "ok": true }))
}

pub fn update_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: UpdateUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&req.key, &schema.key_schema)?;
    let updates_item = json_to_item(&req.updates, &schema)?;
    let pk_name = &schema.key_schema.partition_key.name;
    let sk_name = schema.key_schema.sort_key.as_ref().map(|k| k.name.as_str());

    let mut clauses = Vec::new();
    let mut expr_attr_names = BTreeMap::new();
    let mut expr_attr_values = BTreeMap::new();
    for (idx, (attr, val)) in updates_item.into_iter().enumerate() {
        if attr == *pk_name || sk_name == Some(attr.as_str()) {
            continue;
        }
        let n_ph = format!("#u{idx}");
        let v_ph = format!(":u{idx}");
        clauses.push(format!("{n_ph} = {v_ph}"));
        expr_attr_names.insert(n_ph, attr);
        expr_attr_values.insert(v_ph, val);
    }
    if clauses.is_empty() {
        return Ok(serde_json::json!({ "ok": true }));
    }
    let update = UpdateExpr {
        expression: format!("SET {}", clauses.join(", ")),
        expr_attr_names,
        expr_attr_values,
    };
    update.validate()?;
    let update_req = UpdateItemReq {
        table_id: schema.id,
        key: key.clone(),
        update,
        condition: None,
        return_values: ReturnValues::AllNew,
    };
    let resp = if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::UpdateItem {
                req: update_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::UpdateItem(r) => r,
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch UpdateItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
        client.update_item(&update_req)?
    };
    Ok(serde_json::json!({
        "ok": true,
        "attributes": resp.attributes.map(item_to_json),
    }))
}

pub fn delete_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: DeleteUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&req.key, &schema.key_schema)?;
    let delete_req = DeleteItemReq {
        table_id: schema.id,
        key: key.clone(),
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::DeleteItem {
                req: delete_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::DeleteItem(_) => {}
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch DeleteItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
        client.delete_item(&delete_req)?;
    }
    Ok(serde_json::json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_table_branch_context_rejects_as_of_writes_and_normalizes_main() -> Result<()> {
        assert_eq!(resolve_table_branch_context(None, None, true)?, None);
        assert_eq!(
            resolve_table_branch_context(Some("main"), None, true)?,
            None
        );
        let write_ctx = resolve_table_branch_context(Some("exp/1"), None, true)?.unwrap();
        assert_eq!(write_ctx.branch_name.as_deref(), Some("exp/1"));
        assert_eq!(write_ctx.as_of_ms, None);

        let err =
            resolve_table_branch_context(Some("exp/1"), Some(1_700_000_000_000), true).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(ref msg)
                if msg.as_ref() == "cannot mutate a read-only historical as_of_ms snapshot"
        ));

        let read_ctx =
            resolve_table_branch_context(Some("main"), Some(1_700_000_000_000), false)?.unwrap();
        assert_eq!(read_ctx.branch_name, None);
        assert_eq!(read_ctx.as_of_ms, Some(1_700_000_000_000));
        Ok(())
    }

    #[test]
    fn run_scan_items_traverses_and_paginates_across_split_partitions() -> Result<()> {
        use contracts::{
            controller::ReplicaGroupRecord,
            replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
            table::{
                AbortTransactReq, AckCdcReq, AttributeValue, BatchGetReq, BatchGetResp,
                BatchWriteReq, BatchWriteResp, CommitTransactReq, CompactVectorsReq,
                CompactVectorsResp, DeleteItemResp, GetItemResp, HybridQueryReq, HybridQueryResp,
                KeyAttribute, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp,
                PartitionDirectoryPort, PartitionId, PartitionRange, PollCdcReq, PollCdcResp,
                PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput, PutItemResp,
                QueryResp, ScanResp, StreamConsumerPort, TableId, TableMetricsSnapshot, TableName,
                TransactWriteReq, TransactWriteResp, UpdateItemResp, VectorQueryReq,
                VectorQueryResp, VectorSearchPort,
            },
        };
        use std::{
            net::{Ipv4Addr, SocketAddr},
            sync::Arc,
        };
        use transport::{
            AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
            start_multiplex,
        };

        const TOKEN: &str = "console-multipart-scan-test-token-32b";

        struct SplitScanPort {
            rows: BTreeMap<String, Item>,
        }
        impl SplitScanPort {
            fn new(pks: &[&str]) -> Self {
                let mut rows = BTreeMap::new();
                for &pk in pks {
                    rows.insert(
                        pk.to_owned(),
                        BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]),
                    );
                }
                Self { rows }
            }
        }
        impl TablePort for SplitScanPort {
            fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
                Err(Error::NotFound)
            }
            fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
                Err(Error::NotFound)
            }
            fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
                Err(Error::NotFound)
            }
            fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
                Err(Error::NotFound)
            }
            fn query(&self, _: &QueryReq) -> Result<QueryResp> {
                Err(Error::NotFound)
            }
            fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
                let start = req.exclusive_start_key.as_ref().and_then(|k| match &k.pk {
                    KeyScalar::String(s) => Some(s.as_str()),
                    _ => None,
                });
                let matched: Vec<(&String, &Item)> = self
                    .rows
                    .iter()
                    .filter(|(pk, _)| start.is_none_or(|s| pk.as_str() > s))
                    .collect();
                let take = matched.len().min(req.limit);
                let last_evaluated_key = (take < matched.len() && take > 0).then(|| TableKey {
                    pk: KeyScalar::String(matched[take - 1].0.clone()),
                    sk: None,
                });
                Ok(ScanResp {
                    items: matched[..take]
                        .iter()
                        .map(|(_, it)| (*it).clone())
                        .collect(),
                    last_evaluated_key,
                    scanned_count: take,
                })
            }
            fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
                Err(Error::NotFound)
            }
            fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
                Err(Error::NotFound)
            }
            fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
                Err(Error::NotFound)
            }
            fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
                Err(Error::NotFound)
            }
            fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
                Ok(())
            }
            fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
                Ok(())
            }
            fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
                Err(Error::NotFound)
            }
        }
        impl VectorSearchPort for SplitScanPort {
            fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
                Err(Error::NotFound)
            }
            fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
                Err(Error::NotFound)
            }
            fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
                Err(Error::NotFound)
            }
            fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
                Err(Error::NotFound)
            }
        }
        impl StreamConsumerPort for SplitScanPort {
            fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
                Err(Error::NotFound)
            }
            fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
                Ok(())
            }
        }
        impl PartitionDirectoryPort for SplitScanPort {
            fn get_table_schema(&self, _: TableId) -> Result<TableSchema> {
                Err(Error::NotFound)
            }
            fn get_table_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
                Err(Error::NotFound)
            }
            fn get_directory(&self, _: TableId) -> Result<PartitionDirectorySnapshot> {
                Err(Error::NotFound)
            }
            fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
                Err(Error::NotFound)
            }
        }

        let p0 = Arc::new(SplitScanPort::new(&["alpha", "beta"]));
        let p1 = Arc::new(SplitScanPort::new(&["mango", "zeta"]));
        let srv0 = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                p0.clone(),
                p0.clone(),
                p0,
            )),
        )?;
        let srv1 = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                p1.clone(),
                p1.clone(),
                p1,
            )),
        )?;

        let g0 = ReplicaGroupId([1; 16]);
        let g1 = ReplicaGroupId([2; 16]);
        let r0 = ReplicaId([1; 16]);
        let r1 = ReplicaId([2; 16]);
        let ep0 = AgentEndpoint {
            node_id: "node-0".into(),
            replica_id: Some(r0),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv0.address().port())),
            is_primary: true,
            ready: true,
        };
        let ep1 = AgentEndpoint {
            node_id: "node-1".into(),
            replica_id: Some(r1),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv1.address().port())),
            is_primary: false,
            ready: true,
        };
        let groups = vec![
            ReplicaGroupRecord {
                group_id: g0,
                leader_replica: r0,
                term: AuthorityTerm(1),
                members: vec![r0],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            },
            ReplicaGroupRecord {
                group_id: g1,
                leader_replica: r1,
                term: AuthorityTerm(1),
                members: vec![r1],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            },
        ];
        let pool = AgentPool::new(
            vec![ep0.clone(), ep1.clone()],
            AgentPoolConfig::loopback(TOKEN),
        )?;
        pool.replace_topology(1, vec![ep0, ep1], &groups)?;

        let tid = TableId(55);
        let schema = TableSchema {
            id: tid,
            name: "split_console_tbl".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
        };
        let split_key = KeyScalar::String("m".into()).encode_order_key()?;
        let dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id: tid,
                    start_key: vec![],
                    end_key: Some(split_key.clone()),
                    group_id: g0,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id: tid,
                    start_key: split_key,
                    end_key: None,
                    group_id: g1,
                    epoch: 1,
                },
            ],
        };

        let all = run_scan_items(
            &pool,
            None,
            Some(&dir),
            &schema,
            QueryExecOpts {
                limit: 10,
                exclusive_start_key: None,
                branch_ctx: None,
            },
        )?;
        let all_pks: Vec<&str> = all
            .items
            .iter()
            .map(|v| v["pk"].as_str().unwrap())
            .collect();
        assert_eq!(all_pks, vec!["alpha", "beta", "mango", "zeta"]);
        assert_eq!(all.count, 4);
        assert!(all.next_cursor.is_none());

        let page1 = run_scan_items(
            &pool,
            None,
            Some(&dir),
            &schema,
            QueryExecOpts {
                limit: 2,
                exclusive_start_key: None,
                branch_ctx: None,
            },
        )?;
        assert_eq!(
            page1
                .items
                .iter()
                .map(|v| v["pk"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
        let cursor = page1.next_cursor.as_deref().expect("boundary cursor");
        let page2 = run_scan_items(
            &pool,
            None,
            Some(&dir),
            &schema,
            QueryExecOpts {
                limit: 10,
                exclusive_start_key: Some(decode_cursor(cursor)?),
                branch_ctx: None,
            },
        )?;
        assert_eq!(
            page2
                .items
                .iter()
                .map(|v| v["pk"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["mango", "zeta"]
        );
        assert!(page2.next_cursor.is_none());

        srv0.shutdown()?;
        srv1.shutdown()
    }
}
