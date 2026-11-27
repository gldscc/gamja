//! DynamoDB JSON 1.0 `X-Amz-Target` request mapper and operation dispatcher.

#[path = "mapper_batch.rs"]
mod mapper_batch;

use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo_json::{
        decode_attr_names, decode_attr_values, decode_create_table, decode_item, decode_key,
        decode_return_values, encode_item, encode_key, encode_table_description,
        estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
    vector_http::{
        VectorGatewayBackend, handle_target_compact_vectors, handle_target_hybrid_search,
        handle_target_multivec_search, handle_target_query_vectors,
    },
};
use contracts::table::{
    ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, KeyCondition, PutItemReq, QueryReq,
    TableId, TableKey, TablePort, TableSchema, UpdateExpr, UpdateItemReq,
};
use serde_json::{Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};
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
pub struct TargetAuthMeta {
    pub iam_action: String,
    pub table_names: Vec<String>,
    pub is_write: bool,
}

/// Extract IAM action, referenced table names, and read/write classification from `X-Amz-Target` + JSON.
pub fn inspect_target_auth(target: &str, body: &Value) -> Result<TargetAuthMeta, DynamoError> {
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
                tables.extend(req_items.keys().cloned());
            }
        }
        "DynamoDB_20120810.TransactWriteItems" => {
            if let Some(items) = body.get("TransactItems").and_then(Value::as_array) {
                for entry in items {
                    if let Some(obj) = entry.as_object() {
                        for inner in obj.values() {
                            if let Some(t) = inner.get("TableName").and_then(Value::as_str)
                                && !tables.iter().any(|x| x == t)
                            {
                                tables.push(t.to_owned());
                            }
                        }
                    }
                }
            }
        }
        _ => {
            if let Some(t) = body.get("TableName").and_then(Value::as_str) {
                tables.push(t.to_owned());
            }
        }
    }

    Ok(TargetAuthMeta {
        iam_action: iam_action.to_owned(),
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
        "DynamoDB_20120810.PutItem" => handle_put_item(body, executor, admission),
        "DynamoDB_20120810.GetItem" => handle_get_item(body, executor, admission),
        "DynamoDB_20120810.UpdateItem" => handle_update_item(body, executor, admission),
        "DynamoDB_20120810.DeleteItem" => handle_delete_item(body, executor, admission),
        "DynamoDB_20120810.Query" => handle_query(body, executor, admission),
        "DynamoDB_20120810.Scan" => mapper_batch::handle_scan(body, executor, admission),
        "DynamoDB_20120810.BatchGetItem" => {
            mapper_batch::handle_batch_get(body, executor, admission)
        }
        "DynamoDB_20120810.BatchWriteItem" => {
            mapper_batch::handle_batch_write(body, executor, admission)
        }
        "DynamoDB_20120810.TransactWriteItems" => {
            mapper_batch::handle_transact_write(body, executor, coordinator, admission)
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
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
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

fn handle_put_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "PutItem")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let item_val = obj
        .get("Item")
        .ok_or_else(|| DynamoError::validation("PutItem requires Item"))?;
    let item = decode_item(item_val)?;
    let key = TableKey::from_item(&item, &schema.key_schema)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let wcu = write_cost_wcu(estimate_item_bytes(&item));
    admission.admit_write(schema.id, schema.throughput, wcu)?;

    let req = PutItemReq {
        table_id: schema.id,
        item,
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = exec_for_key(executor, schema.id, &pk_bytes, |port| port.put_item(&req))?;
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

fn handle_get_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "GetItem")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let key = decode_key(
        obj.get("Key")
            .ok_or_else(|| DynamoError::validation("GetItem requires Key"))?,
        &schema.key_schema,
    )?;
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

    let req = GetItemReq {
        table_id: schema.id,
        key: key.clone(),
        consistent_read,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
    };
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = exec_for_key(executor, schema.id, &pk_bytes, |port| port.get_item(&req))?;
    let mut out = Map::new();
    if let Some(item) = resp.item {
        out.insert("Item".into(), Value::Object(encode_item(&item)));
    }
    Ok(Value::Object(out))
}

fn handle_update_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "UpdateItem")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let key = decode_key(
        obj.get("Key")
            .ok_or_else(|| DynamoError::validation("UpdateItem requires Key"))?,
        &schema.key_schema,
    )?;
    admission.admit_write(schema.id, schema.throughput, write_cost_wcu(1024))?;

    let update_expr = obj
        .get("UpdateExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("UpdateItem requires UpdateExpression"))?;
    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let update = UpdateExpr {
        expression: update_expr.to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    };
    let condition = obj
        .get("ConditionExpression")
        .and_then(Value::as_str)
        .map(|expr| ConditionExpr {
            expression: expr.to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        });
    let req = UpdateItemReq {
        table_id: schema.id,
        key: key.clone(),
        update,
        condition,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = exec_for_key(executor, schema.id, &pk_bytes, |port| {
        port.update_item(&req)
    })?;
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

fn handle_delete_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "DeleteItem")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let key = decode_key(
        obj.get("Key")
            .ok_or_else(|| DynamoError::validation("DeleteItem requires Key"))?,
        &schema.key_schema,
    )?;
    admission.admit_write(schema.id, schema.throughput, write_cost_wcu(1024))?;
    let req = DeleteItemReq {
        table_id: schema.id,
        key: key.clone(),
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = exec_for_key(executor, schema.id, &pk_bytes, |port| {
        port.delete_item(&req)
    })?;
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

fn handle_query(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "Query")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let index_name = opt_str(obj, "IndexName");
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let key_cond_expr = obj
        .get("KeyConditionExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("Query requires KeyConditionExpression"))?;
    let key_condition = KeyCondition {
        expression: key_cond_expr.to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    };
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        });

    let last_key_schema = effective_query_key_schema(&schema, index_name.as_deref())?;
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, &last_key_schema)?),
        None => None,
    };

    let req = QueryReq {
        table_id: schema.id,
        index_name,
        key_condition,
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        consistent_read,
        scan_index_forward: obj
            .get("ScanIndexForward")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        limit,
        exclusive_start_key,
    };

    let resp = match extract_query_pk_bytes(&req, &schema) {
        Some(pk_bytes) => exec_for_key(executor, schema.id, &pk_bytes, |port| port.query(&req))?,
        None => executor
            .primary_port()?
            .query(&req)
            .map_err(DynamoErrorMapper::from_model_error)?,
    };

    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|it| Value::Object(encode_item(it)))
        .collect();
    let mut out = serde_json::json!({
        "Items": items,
        "Count": resp.items.len(),
        "ScannedCount": resp.scanned_count,
    });
    if let Some(lek) = &resp.last_evaluated_key {
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, &last_key_schema));
    }
    Ok(out)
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
        Err(err) if is_partition_retryable_error(&err) => {
            let _ = executor.refresh_directory(table_id)?;
            let fresh = executor.route_key(table_id, pk_bytes)?;
            let fresh_port = executor.port_for_partition(table_id, fresh.id)?;
            op(fresh_port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

fn effective_query_key_schema(
    schema: &TableSchema,
    index_name: Option<&str>,
) -> Result<contracts::table::KeySchema, DynamoError> {
    let Some(idx) = index_name else {
        return Ok(schema.key_schema.clone());
    };
    if let Some(lsi) = schema.lsis.iter().find(|l| l.name == idx) {
        return Ok(contracts::table::KeySchema {
            partition_key: schema.key_schema.partition_key.clone(),
            sort_key: Some(lsi.sort_key.clone()),
        });
    }
    if let Some(gsi) = schema.gsis.iter().find(|g| g.name == idx) {
        return Ok(gsi.key_schema.clone());
    }
    Err(DynamoError::not_found(format!("index '{idx}' not found")))
}

fn extract_query_pk_bytes(req: &QueryReq, schema: &TableSchema) -> Option<Vec<u8>> {
    let pk_name = &schema.key_schema.partition_key.name;
    let expected_kind = schema.key_schema.partition_key.kind;
    let mut candidates = vec![pk_name.as_str()];
    for (alias, target) in &req.key_condition.expr_attr_names {
        if target == pk_name {
            candidates.push(alias.as_str());
        }
    }
    let expr = &req.key_condition.expression;
    for ident in candidates {
        let mut search_from = 0;
        while let Some(rel) = expr[search_from..].find(ident) {
            let start = search_from + rel;
            let end = start + ident.len();
            let before_ok = start == 0
                || (!expr.as_bytes()[start - 1].is_ascii_alphanumeric()
                    && expr.as_bytes()[start - 1] != b'_');
            let after = expr[end..].trim_start();
            if before_ok
                && let Some(rhs) = after.strip_prefix('=')
                && let rhs = rhs.trim_start()
                && rhs.starts_with(':')
            {
                let token_len = rhs
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b':')
                    .count();
                if let Some(attr) = req.key_condition.expr_attr_values.get(&rhs[..token_len])
                    && let Ok(scalar) = attr.as_key_scalar(expected_kind)
                {
                    return scalar.encode_order_key().ok();
                }
            }
            search_from = end;
        }
    }
    None
}

fn parse_opt_condition(obj: &Map<String, Value>) -> Result<Option<ConditionExpr>, DynamoError> {
    let Some(expr) = obj.get("ConditionExpression").and_then(Value::as_str) else {
        return Ok(None);
    };
    Ok(Some(ConditionExpr {
        expression: expr.to_owned(),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
        expr_attr_values: decode_attr_values(obj.get("ExpressionAttributeValues"))?,
    }))
}

fn encode_attributes_resp(attrs: Option<&contracts::table::Item>) -> Value {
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
