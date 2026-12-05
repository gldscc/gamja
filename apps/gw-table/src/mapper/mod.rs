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
use contracts::table::{ConditionExpr, TableId, TablePort, is_partition_moved_error};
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

/// Pre-parsed target metadata for SigV4 & IAM authorization prior to execution.
#[derive(Clone, Debug)]
pub struct TargetAuthMeta<'a> {
    pub iam_action: &'static str,
    pub table_names: Vec<&'a str>,
    pub is_write: bool,
}

/// Extract IAM action, referenced table names, and read/write classification from `X-Amz-Target` + JSON.
pub fn inspect_target_auth<'a>(
    target: &str,
    body: &'a Value,
) -> Result<TargetAuthMeta<'a>, DynamoError> {
    let (iam_action, is_write) = match target {
        "DynamoDB_20120810.CreateTable" => ("dynamodb:CreateTable", true),
        "DynamoDB_20120810.DescribeTable" => ("dynamodb:DescribeTable", false),
        "DynamoDB_20120810.ListTables" => ("dynamodb:ListTables", false),
        "DynamoDB_20120810.DeleteTable" => ("dynamodb:DeleteTable", true),
        "DynamoDB_20120810.PutItem" => ("dynamodb:PutItem", true),
        "DynamoDB_20120810.GetItem" => ("dynamodb:GetItem", false),
        "DynamoDB_20120810.UpdateItem" => ("dynamodb:UpdateItem", true),
        "DynamoDB_20120810.DeleteItem" => ("dynamodb:DeleteItem", true),
        "DynamoDB_20120810.Query" => ("dynamodb:Query", false),
        "DynamoDB_20120810.Scan" => ("dynamodb:Scan", false),
        "DynamoDB_20120810.BatchGetItem" => ("dynamodb:BatchGetItem", false),
        "DynamoDB_20120810.BatchWriteItem" => ("dynamodb:BatchWriteItem", true),
        "DynamoDB_20120810.TransactGetItems" => ("dynamodb:TransactGetItems", false),
        "DynamoDB_20120810.TransactWriteItems" => ("dynamodb:TransactWriteItems", true),
        "GamjaVector_20260101.QueryVectors" => ("gamjavector:QueryVectors", false),
        "GamjaVector_20260101.CompactVectors" => ("gamjavector:CompactVectors", true),
        "GamjaVector_20260101.HybridSearch" | "GamjaVector_20250101.HybridSearch" => {
            ("gamjavector:HybridSearch", false)
        }
        "GamjaVector_20260101.MultiVectorSearch" | "GamjaVector_20250101.MultiVectorSearch" => {
            ("gamjavector:MultiVectorSearch", false)
        }
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported X-Amz-Target '{other}'"
            )));
        }
    };

    let mut tables = Vec::new();
    match target {
        "DynamoDB_20120810.ListTables" => {}
        "DynamoDB_20120810.BatchGetItem" | "DynamoDB_20120810.BatchWriteItem" => {
            if let Some(req_items) = body.get("RequestItems").and_then(Value::as_object) {
                tables.extend(req_items.keys().map(String::as_str));
            }
        }
        "DynamoDB_20120810.TransactGetItems" => {
            if let Some(items) = body.get("TransactItems").and_then(Value::as_array) {
                for entry in items {
                    if let Some(t) = entry
                        .get("Get")
                        .and_then(|get| get.get("TableName"))
                        .and_then(Value::as_str)
                        && !tables.contains(&t)
                    {
                        tables.push(t);
                    }
                }
            }
        }
        "DynamoDB_20120810.TransactWriteItems" => {
            if let Some(items) = body.get("TransactItems").and_then(Value::as_array) {
                for entry in items {
                    if let Some(obj) = entry.as_object() {
                        for inner in obj.values() {
                            if let Some(t) = inner.get("TableName").and_then(Value::as_str)
                                && !tables.contains(&t)
                            {
                                tables.push(t);
                            }
                        }
                    }
                }
            }
        }
        _ => {
            if let Some(t) = body.get("TableName").and_then(Value::as_str) {
                tables.push(t);
            }
        }
    }

    Ok(TargetAuthMeta {
        iam_action,
        table_names: tables,
        is_write,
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
    match target {
        "DynamoDB_20120810.CreateTable" => handle_create_table(body, control),
        "DynamoDB_20120810.DescribeTable" => handle_describe_table(body, control),
        "DynamoDB_20120810.ListTables" => handle_list_tables(body, control),
        "DynamoDB_20120810.DeleteTable" => handle_delete_table(body, control, admission),
        "DynamoDB_20120810.PutItem" => item::handle_put_item(body, executor, admission),
        "DynamoDB_20120810.GetItem" => item::handle_get_item(body, executor, admission),
        "DynamoDB_20120810.UpdateItem" => item::handle_update_item(body, executor, admission),
        "DynamoDB_20120810.DeleteItem" => item::handle_delete_item(body, executor, admission),
        "DynamoDB_20120810.Query" => item::handle_query(body, executor, admission),
        "DynamoDB_20120810.Scan" => scan::handle_scan(body, executor, admission),
        "DynamoDB_20120810.BatchGetItem" => batch::handle_batch_get(body, executor, admission),
        "DynamoDB_20120810.BatchWriteItem" => batch::handle_batch_write(body, executor, admission),
        "DynamoDB_20120810.TransactGetItems" => {
            transact_get::handle_transact_get(body, executor, admission)
        }
        "DynamoDB_20120810.TransactWriteItems" => {
            transact::handle_transact_write(body, executor, coordinator, admission)
        }
        "GamjaVector_20260101.QueryVectors" => {
            handle_target_query_vectors(body, executor, vector_backend, admission)
        }
        "GamjaVector_20260101.CompactVectors" => {
            handle_target_compact_vectors(body, executor, vector_backend)
        }
        "GamjaVector_20260101.HybridSearch" | "GamjaVector_20250101.HybridSearch" => {
            handle_target_hybrid_search(body, executor, vector_backend, admission)
        }
        "GamjaVector_20260101.MultiVectorSearch" | "GamjaVector_20250101.MultiVectorSearch" => {
            handle_target_multivec_search(body, executor, vector_backend, admission)
        }
        other => Err(DynamoError::validation(format!(
            "unsupported X-Amz-Target '{other}'"
        ))),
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
    body.get("TableName")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("request requires TableName"))
}

pub(crate) fn as_obj<'a>(body: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    body.as_object()
        .ok_or_else(|| DynamoError::validation(format!("{op} body must be a JSON object")))
}

pub(crate) fn opt_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}
