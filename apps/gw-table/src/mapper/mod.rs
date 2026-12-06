//! DynamoDB JSON 1.0 `X-Amz-Target` request mapper and operation dispatcher.

mod batch;
mod item;
mod scan;
mod transact;
mod transact_get;

use crate::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo::{
        decode_attr_names, decode_attr_values, decode_create_table, encode_item,
        encode_table_description,
    },
    error::{DynamoError, DynamoErrorMapper},
    vector::{
        VectorGatewayBackend, handle_target_compact_vectors, handle_target_hybrid_search,
        handle_target_multivec_search, handle_target_query_vectors,
    },
};
use contracts::{
    iam_actions::{dynamodb as ddb_act, gamjavector as vec_act},
    table::{ConditionExpr, TableId, TablePort, is_partition_moved_error},
};
use serde_json::{Map, Value};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

/// Control-plane table catalog port (delegating to `ControllerClient` in production).
pub trait TableControlPlane: Send + Sync {
    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError>;
    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError>;
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError>;
    fn delete_table(&self, table_name: &str) -> Result<DeleteTableReply, DynamoError>;
}

/// Table extraction scope for an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableScope {
    /// Account-wide / non-table-scoped operation (`ListTables`).
    None,
    /// Single table via canonical PascalCase `"TableName"`.
    SingleTableName,
    /// Multi-table batch via `"RequestItems"` object keys.
    RequestItems,
    /// Read transaction via `"TransactItems[].Get.TableName"`.
    TransactGetItems,
    /// Write transaction via `"TransactItems[].<Op>.TableName"`.
    TransactWriteItems,
}

/// Canonical operation identifier for DynamoDB JSON 1.0 and GamjaVector targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOp {
    CreateTable,
    DescribeTable,
    ListTables,
    DeleteTable,
    PutItem,
    GetItem,
    UpdateItem,
    DeleteItem,
    Query,
    Scan,
    BatchGetItem,
    BatchWriteItem,
    TransactGetItems,
    TransactWriteItems,
    QueryVectors,
    CompactVectors,
    HybridSearch,
    MultiVectorSearch,
}

/// Canonical operation metadata and single table extraction authority for `gw-table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetSpec {
    pub op: TargetOp,
    pub iam_action: &'static str,
    pub is_write: bool,
    pub table_scope: TableScope,
}

impl TargetSpec {
    /// Parse an `X-Amz-Target` header into its canonical [`TargetSpec`].
    pub fn parse(target: &str) -> Result<Self, DynamoError> {
        match target {
            "DynamoDB_20120810.CreateTable" => Ok(Self::for_op(TargetOp::CreateTable)),
            "DynamoDB_20120810.DescribeTable" => Ok(Self::for_op(TargetOp::DescribeTable)),
            "DynamoDB_20120810.ListTables" => Ok(Self::for_op(TargetOp::ListTables)),
            "DynamoDB_20120810.DeleteTable" => Ok(Self::for_op(TargetOp::DeleteTable)),
            "DynamoDB_20120810.PutItem" => Ok(Self::for_op(TargetOp::PutItem)),
            "DynamoDB_20120810.GetItem" => Ok(Self::for_op(TargetOp::GetItem)),
            "DynamoDB_20120810.UpdateItem" => Ok(Self::for_op(TargetOp::UpdateItem)),
            "DynamoDB_20120810.DeleteItem" => Ok(Self::for_op(TargetOp::DeleteItem)),
            "DynamoDB_20120810.Query" => Ok(Self::for_op(TargetOp::Query)),
            "DynamoDB_20120810.Scan" => Ok(Self::for_op(TargetOp::Scan)),
            "DynamoDB_20120810.BatchGetItem" => Ok(Self::for_op(TargetOp::BatchGetItem)),
            "DynamoDB_20120810.BatchWriteItem" => Ok(Self::for_op(TargetOp::BatchWriteItem)),
            "DynamoDB_20120810.TransactGetItems" => Ok(Self::for_op(TargetOp::TransactGetItems)),
            "DynamoDB_20120810.TransactWriteItems" => {
                Ok(Self::for_op(TargetOp::TransactWriteItems))
            }
            "GamjaVector_20260101.QueryVectors" => Ok(Self::for_op(TargetOp::QueryVectors)),
            "GamjaVector_20260101.CompactVectors" => Ok(Self::for_op(TargetOp::CompactVectors)),
            "GamjaVector_20260101.HybridSearch" | "GamjaVector_20250101.HybridSearch" => {
                Ok(Self::for_op(TargetOp::HybridSearch))
            }
            "GamjaVector_20260101.MultiVectorSearch" | "GamjaVector_20250101.MultiVectorSearch" => {
                Ok(Self::for_op(TargetOp::MultiVectorSearch))
            }
            other => Err(DynamoError::validation(format!(
                "unsupported X-Amz-Target '{other}'"
            ))),
        }
    }

    /// Return the canonical [`TargetSpec`] for a [`TargetOp`].
    pub const fn for_op(op: TargetOp) -> Self {
        match op {
            TargetOp::CreateTable => Self {
                op,
                iam_action: ddb_act::CREATE_TABLE,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::DescribeTable => Self {
                op,
                iam_action: ddb_act::DESCRIBE_TABLE,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::ListTables => Self {
                op,
                iam_action: ddb_act::LIST_TABLES,
                is_write: false,
                table_scope: TableScope::None,
            },
            TargetOp::DeleteTable => Self {
                op,
                iam_action: ddb_act::DELETE_TABLE,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::PutItem => Self {
                op,
                iam_action: ddb_act::PUT_ITEM,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::GetItem => Self {
                op,
                iam_action: ddb_act::GET_ITEM,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::UpdateItem => Self {
                op,
                iam_action: ddb_act::UPDATE_ITEM,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::DeleteItem => Self {
                op,
                iam_action: ddb_act::DELETE_ITEM,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::Query => Self {
                op,
                iam_action: ddb_act::QUERY,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::Scan => Self {
                op,
                iam_action: ddb_act::SCAN,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::BatchGetItem => Self {
                op,
                iam_action: ddb_act::BATCH_GET_ITEM,
                is_write: false,
                table_scope: TableScope::RequestItems,
            },
            TargetOp::BatchWriteItem => Self {
                op,
                iam_action: ddb_act::BATCH_WRITE_ITEM,
                is_write: true,
                table_scope: TableScope::RequestItems,
            },
            TargetOp::TransactGetItems => Self {
                op,
                iam_action: ddb_act::TRANSACT_GET_ITEMS,
                is_write: false,
                table_scope: TableScope::TransactGetItems,
            },
            TargetOp::TransactWriteItems => Self {
                op,
                iam_action: ddb_act::TRANSACT_WRITE_ITEMS,
                is_write: true,
                table_scope: TableScope::TransactWriteItems,
            },
            TargetOp::QueryVectors => Self {
                op,
                iam_action: vec_act::QUERY_VECTORS,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::CompactVectors => Self {
                op,
                iam_action: vec_act::COMPACT_VECTORS,
                is_write: true,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::HybridSearch => Self {
                op,
                iam_action: vec_act::HYBRID_SEARCH,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
            TargetOp::MultiVectorSearch => Self {
                op,
                iam_action: vec_act::MULTI_VECTOR_SEARCH,
                is_write: false,
                table_scope: TableScope::SingleTableName,
            },
        }
    }

    /// Whether authorization requires at least one concrete target table name.
    pub const fn is_table_scoped(&self) -> bool {
        !matches!(self.table_scope, TableScope::None)
    }

    /// Single canonical authority for extracting target table names across DynamoDB and Vector ops.
    pub fn tables<'a>(&self, body: &'a Value) -> Result<Vec<&'a str>, DynamoError> {
        match self.table_scope {
            TableScope::None => Ok(Vec::new()),
            TableScope::SingleTableName => Ok(vec![require_table_name(body)?]),
            TableScope::RequestItems => extract_request_items_tables(body),
            TableScope::TransactGetItems => extract_transact_get_tables(body),
            TableScope::TransactWriteItems => extract_transact_write_tables(body),
        }
    }
}

/// Pre-parsed target metadata for SigV4 & IAM authorization prior to execution.
#[derive(Clone, Debug)]
pub struct TargetAuthMeta<'a> {
    pub op: TargetOp,
    pub iam_action: &'static str,
    pub table_names: Vec<&'a str>,
    pub table_scoped: bool,
    pub is_write: bool,
}

/// Extract IAM action, referenced table names, and read/write classification from `X-Amz-Target` + JSON.
pub fn inspect_target_auth<'a>(
    target: &str,
    body: &'a Value,
) -> Result<TargetAuthMeta<'a>, DynamoError> {
    let spec = TargetSpec::parse(target)?;
    let table_names = spec.tables(body)?;
    if spec.is_table_scoped() && table_names.is_empty() {
        return Err(DynamoError::validation(
            "table-scoped request requires at least one TableName",
        ));
    }

    Ok(TargetAuthMeta {
        op: spec.op,
        iam_action: spec.iam_action,
        table_names,
        table_scoped: spec.is_table_scoped(),
        is_write: spec.is_write,
    })
}

/// Dispatch one parsed DynamoDB JSON 1.0 or GamjaVector operation.
pub fn dispatch_target(
    target: &str,
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    coordinator: &TransactCoordinator,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    match TargetSpec::parse(target)?.op {
        TargetOp::CreateTable => handle_create_table(body, control),
        TargetOp::DescribeTable => handle_describe_table(body, control),
        TargetOp::ListTables => handle_list_tables(body, control),
        TargetOp::DeleteTable => handle_delete_table(body, control, admission),
        TargetOp::PutItem => item::handle_put_item(body, executor, admission),
        TargetOp::GetItem => item::handle_get_item(body, executor, admission),
        TargetOp::UpdateItem => item::handle_update_item(body, executor, admission),
        TargetOp::DeleteItem => item::handle_delete_item(body, executor, admission),
        TargetOp::Query => item::handle_query(body, executor, admission),
        TargetOp::Scan => scan::handle_scan(body, executor, admission),
        TargetOp::BatchGetItem => batch::handle_batch_get(body, executor, admission),
        TargetOp::BatchWriteItem => batch::handle_batch_write(body, executor, admission),
        TargetOp::TransactGetItems => transact_get::handle_transact_get(body, executor, admission),
        TargetOp::TransactWriteItems => {
            transact::handle_transact_write(body, executor, coordinator, admission)
        }
        TargetOp::QueryVectors => {
            handle_target_query_vectors(body, executor, vector_backend, admission)
        }
        TargetOp::CompactVectors => handle_target_compact_vectors(body, executor, vector_backend),
        TargetOp::HybridSearch => {
            handle_target_hybrid_search(body, executor, vector_backend, admission)
        }
        TargetOp::MultiVectorSearch => {
            handle_target_multivec_search(body, executor, vector_backend, admission)
        }
    }
}

fn handle_create_table(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let now_ms = model::time::now_ms();
    let (schema, initial_partitions) = decode_create_table(body, now_ms)?;
    let req = CreateTableRequest {
        schema,
        initial_partitions,
    };
    let reply = control.create_table(&req)?;
    Ok(serde_json::json!({
        "TableDescription": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE")
    }))
}

fn handle_describe_table(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let name = require_table_name(body)?;
    let reply = control.describe_table(name)?;
    Ok(serde_json::json!({
        "Table": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE")
    }))
}

fn handle_list_tables(body: &Value, control: &dyn TableControlPlane) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("ListTables body must be an object"))?;
    let req = ListTablesRequest {
        exclusive_start_table_name: obj
            .get("ExclusiveStartTableName")
            .and_then(Value::as_str)
            .map(str::to_owned),
        limit: obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize,
    };
    let reply = control.list_tables(&req)?;
    let names: Vec<Value> = reply
        .tables
        .into_iter()
        .map(|s| Value::String(s.name))
        .collect();
    let mut out = serde_json::json!({ "TableNames": names });
    if let Some(last) = reply.last_evaluated_table_name {
        out["LastEvaluatedTableName"] = Value::String(last);
    }
    Ok(out)
}

fn handle_delete_table(
    body: &Value,
    control: &dyn TableControlPlane,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let name = require_table_name(body)?;
    let reply = control.delete_table(name)?;
    admission.invalidate(reply.table_id);
    Ok(serde_json::json!({
        "TableDescription": {
            "TableName": reply.table_name,
            "TableId": reply.table_id.get(),
            "TableStatus": if reply.deleted { "DELETING" } else { "ACTIVE" },
        }
    }))
}

pub(crate) fn exec_for_key<T>(
    executor: &dyn PartitionExecutor,
    table_id: TableId,
    pk_bytes: &[u8],
    op: impl Fn(&dyn TablePort) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let range = executor.route_key(table_id, pk_bytes)?;
    let port = executor.port_for_partition(table_id, range.id)?;
    match op(port.as_ref()) {
        Ok(v) => Ok(v),
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(table_id)?;
            let fresh = executor.route_key(table_id, pk_bytes)?;
            let fresh_port = executor.port_for_partition(table_id, fresh.id)?;
            op(fresh_port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

pub(super) fn parse_opt_condition(
    obj: &Map<String, Value>,
) -> Result<Option<ConditionExpr>, DynamoError> {
    let Some(expr) = obj.get("ConditionExpression").and_then(Value::as_str) else {
        return Ok(None);
    };
    Ok(Some(ConditionExpr {
        expression: expr.to_owned(),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
        expr_attr_values: decode_attr_values(obj.get("ExpressionAttributeValues"))?,
    }))
}

pub(super) fn encode_attributes_resp(attrs: Option<&contracts::table::Item>) -> Value {
    let mut out = Map::new();
    if let Some(item) = attrs {
        out.insert("Attributes".into(), Value::Object(encode_item(item)));
    }
    Value::Object(out)
}

pub(crate) fn require_table_name(body: &Value) -> Result<&str, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("request body must be a JSON object"))?;
    require_non_empty_table_field(obj, "request requires TableName")
}

fn require_non_empty_table_field<'a>(
    obj: &'a Map<String, Value>,
    msg: &str,
) -> Result<&'a str, DynamoError> {
    obj.get("TableName")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| DynamoError::validation(msg))
}

fn extract_request_items_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    let obj = as_obj(body, "Batch")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("request requires RequestItems"))?;
    if req_items.is_empty() {
        return Err(DynamoError::validation("RequestItems must not be empty"));
    }
    let mut tables = Vec::with_capacity(req_items.len());
    for table in req_items.keys() {
        if table.trim().is_empty() {
            return Err(DynamoError::validation(
                "RequestItems contains empty TableName",
            ));
        }
        tables.push(table.as_str());
    }
    Ok(tables)
}

fn extract_transact_get_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactGetItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactGetItem must contain only the Get operation",
            ));
        }
        let get_obj = entry_obj
            .get("Get")
            .and_then(Value::as_object)
            .ok_or_else(|| DynamoError::validation("TransactGetItem requires a Get object"))?;
        require_non_empty_table_field(get_obj, "TransactGet Get requires TableName")
    })
}

fn extract_transact_write_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactWriteItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactItem must contain exactly one operation",
            ));
        }
        let (_, inner) = entry_obj.iter().next().ok_or_else(|| {
            DynamoError::validation("TransactItem must contain exactly one operation")
        })?;
        let inner_obj = inner
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem operation must be an object"))?;
        require_non_empty_table_field(inner_obj, "TransactItem requires TableName")
    })
}

fn extract_transact_tables<'a>(
    body: &'a Value,
    op: &str,
    extract_entry: impl Fn(&'a Map<String, Value>) -> Result<&'a str, DynamoError>,
) -> Result<Vec<&'a str>, DynamoError> {
    let obj = as_obj(body, op)?;
    let items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation(format!("{op} requires TransactItems")))?;
    if items.is_empty() {
        return Err(DynamoError::validation(format!(
            "{op} requires at least 1 item"
        )));
    }
    let mut tables = Vec::new();
    for entry in items {
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem must be an object"))?;
        let table = extract_entry(entry_obj)?;
        if !tables.contains(&table) {
            tables.push(table);
        }
    }
    Ok(tables)
}

pub(crate) fn as_obj<'a>(body: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    body.as_object()
        .ok_or_else(|| DynamoError::validation(format!("{op} body must be a JSON object")))
}

pub(crate) fn opt_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DynamoErrorCode;
    use serde_json::json;

    #[test]
    fn target_spec_extracts_tables_across_dynamo_and_vector_ops() {
        for target in [
            "DynamoDB_20120810.CreateTable",
            "DynamoDB_20120810.DescribeTable",
            "DynamoDB_20120810.DeleteTable",
            "DynamoDB_20120810.PutItem",
            "DynamoDB_20120810.GetItem",
            "DynamoDB_20120810.UpdateItem",
            "DynamoDB_20120810.DeleteItem",
            "DynamoDB_20120810.Query",
            "DynamoDB_20120810.Scan",
            "GamjaVector_20260101.QueryVectors",
            "GamjaVector_20260101.CompactVectors",
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20250101.HybridSearch",
            "GamjaVector_20260101.MultiVectorSearch",
            "GamjaVector_20250101.MultiVectorSearch",
        ] {
            let spec = TargetSpec::parse(target).unwrap();
            assert!(spec.is_table_scoped(), "{target} must be table-scoped");
            let body = json!({ "TableName": "orders" });
            let tables = spec.tables(&body).unwrap();
            assert_eq!(tables, vec!["orders"], "target {target}");
        }

        let list_spec = TargetSpec::parse("DynamoDB_20120810.ListTables").unwrap();
        assert!(!list_spec.is_table_scoped());
        assert!(list_spec.tables(&json!({})).unwrap().is_empty());

        for batch_target in [
            "DynamoDB_20120810.BatchGetItem",
            "DynamoDB_20120810.BatchWriteItem",
        ] {
            let spec = TargetSpec::parse(batch_target).unwrap();
            let body = json!({
                "RequestItems": {
                    "alpha": { "Keys": [] },
                    "beta": { "Keys": [] }
                }
            });
            let tables = spec.tables(&body).unwrap();
            assert_eq!(tables, vec!["alpha", "beta"]);
        }

        let tget = TargetSpec::parse("DynamoDB_20120810.TransactGetItems").unwrap();
        assert_eq!(
            tget.tables(&json!({
                "TransactItems": [
                    { "Get": { "TableName": "orders", "Key": {} } },
                    { "Get": { "TableName": "users", "Key": {} } },
                    { "Get": { "TableName": "orders", "Key": {} } }
                ]
            }))
            .unwrap(),
            vec!["orders", "users"]
        );

        let twrite = TargetSpec::parse("DynamoDB_20120810.TransactWriteItems").unwrap();
        assert_eq!(
            twrite
                .tables(&json!({
                    "TransactItems": [
                        { "Put": { "TableName": "orders", "Item": {} } },
                        { "Update": { "TableName": "ledger", "Key": {} } },
                        { "ConditionCheck": { "TableName": "orders", "Key": {} } },
                        { "Delete": { "TableName": "audit", "Key": {} } }
                    ]
                }))
                .unwrap(),
            vec!["orders", "ledger", "audit"]
        );
    }

    #[test]
    fn target_spec_rejects_snake_case_table_name_and_empty_table_sets() {
        for target in [
            "DynamoDB_20120810.GetItem",
            "DynamoDB_20120810.PutItem",
            "GamjaVector_20260101.QueryVectors",
            "GamjaVector_20260101.CompactVectors",
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20260101.MultiVectorSearch",
        ] {
            let spec = TargetSpec::parse(target).unwrap();
            for bad in [
                json!({ "table_name": "orders" }),
                json!({ "TableName": "" }),
                json!({ "TableName": "   " }),
                json!({}),
            ] {
                let err = spec.tables(&bad).unwrap_err();
                assert_eq!(
                    err.code,
                    DynamoErrorCode::ValidationException,
                    "expected ValidationException for {target} body={bad}"
                );
            }
        }

        for (target, bad) in [
            (
                "DynamoDB_20120810.BatchGetItem",
                json!({ "RequestItems": {} }),
            ),
            (
                "DynamoDB_20120810.BatchWriteItem",
                json!({ "RequestItems": {} }),
            ),
            (
                "DynamoDB_20120810.BatchGetItem",
                json!({ "RequestItems": { "": { "Keys": [] } } }),
            ),
            (
                "DynamoDB_20120810.TransactGetItems",
                json!({ "TransactItems": [] }),
            ),
            (
                "DynamoDB_20120810.TransactWriteItems",
                json!({ "TransactItems": [] }),
            ),
            (
                "DynamoDB_20120810.TransactGetItems",
                json!({ "TransactItems": [{ "Get": { "table_name": "orders" } }] }),
            ),
            (
                "DynamoDB_20120810.TransactWriteItems",
                json!({ "TransactItems": [{ "Put": { "table_name": "orders" } }] }),
            ),
        ] {
            let err = inspect_target_auth(target, &bad).unwrap_err();
            assert_eq!(
                err.code,
                DynamoErrorCode::ValidationException,
                "expected ValidationException for {target} body={bad}"
            );
        }
    }
}
