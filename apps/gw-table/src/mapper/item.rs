//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    as_obj, encode_attributes_resp, exec_for_key, opt_str, parse_opt_condition, require_table_name,
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, decode_return_values,
        encode_item, encode_key, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{
    ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, KeyCondition, KeySchema, PutItemReq,
    QueryReq, TableKey, TableSchema, UpdateExpr, UpdateItemReq,
};
use serde_json::{Map, Value};
use std::borrow::Cow;

pub(super) fn handle_put_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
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

    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let req = PutItemReq {
        table_id: schema.id,
        item,
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = match &branch_ctx {
        Some(ctx) => {
            crate::branch::ensure_branch_port(executor.branch_port())?.put_item_branch(&req, ctx)?
        }
        None => exec_for_key(executor, schema.id, &pk_bytes, |port| port.put_item(&req))?,
    };
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

pub(super) fn handle_get_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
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

    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
    };
    let resp = match &branch_ctx {
        Some(ctx) => {
            crate::branch::ensure_branch_port(executor.branch_port())?.get_item_branch(&req, ctx)?
        }
        None => exec_for_key(executor, schema.id, &pk_bytes, |port| port.get_item(&req))?,
    };
    let mut out = Map::new();
    if let Some(item) = resp.item {
        out.insert("Item".into(), Value::Object(encode_item(&item)));
    }
    Ok(Value::Object(out))
}

pub(super) fn handle_update_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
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
    let (update, condition) = match obj.get("ConditionExpression").and_then(Value::as_str) {
        Some(cond_expr) => (
            UpdateExpr {
                expression: update_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            },
            Some(ConditionExpr {
                expression: cond_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            }),
        ),
        None => (
            UpdateExpr {
                expression: update_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            },
            None,
        ),
    };
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let req = UpdateItemReq {
        table_id: schema.id,
        key,
        update,
        condition,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = match &branch_ctx {
        Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
            .update_item_branch(&req, ctx)?,
        None => exec_for_key(executor, schema.id, &pk_bytes, |port| {
            port.update_item(&req)
        })?,
    };
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

pub(super) fn handle_delete_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
    let obj = as_obj(body, "DeleteItem")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let key = decode_key(
        obj.get("Key")
            .ok_or_else(|| DynamoError::validation("DeleteItem requires Key"))?,
        &schema.key_schema,
    )?;
    admission.admit_write(schema.id, schema.throughput, write_cost_wcu(1024))?;
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let req = DeleteItemReq {
        table_id: schema.id,
        key,
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = match &branch_ctx {
        Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
            .delete_item_branch(&req, ctx)?,
        None => exec_for_key(executor, schema.id, &pk_bytes, |port| {
            port.delete_item(&req)
        })?,
    };
    Ok(encode_attributes_resp(resp.attributes.as_ref()))
}

pub(super) fn handle_query(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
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
    let (key_condition, filter) = match obj.get("FilterExpression").and_then(Value::as_str) {
        Some(filter_expr) => (
            KeyCondition {
                expression: key_cond_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            },
            Some(FilterExpr {
                expression: filter_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            }),
        ),
        None => (
            KeyCondition {
                expression: key_cond_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            },
            None,
        ),
    };

    let last_key_schema = effective_query_key_schema(&schema, index_name.as_deref())?;
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, last_key_schema.as_ref())?),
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

    let resp = match &branch_ctx {
        Some(ctx) => {
            crate::branch::ensure_branch_port(executor.branch_port())?.query_branch(&req, ctx)?
        }
        None => match extract_query_pk_bytes(&req, &schema) {
            Some(pk_bytes) => {
                exec_for_key(executor, schema.id, &pk_bytes, |port| port.query(&req))?
            }
            None => executor
                .primary_port()?
                .query(&req)
                .map_err(DynamoErrorMapper::from_model_error)?,
        },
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
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, last_key_schema.as_ref()));
    }
    Ok(out)
}

fn effective_query_key_schema<'a>(
    schema: &'a TableSchema,
    index_name: Option<&str>,
) -> Result<Cow<'a, KeySchema>, DynamoError> {
    let Some(idx) = index_name else {
        return Ok(Cow::Borrowed(&schema.key_schema));
    };
    if let Some(lsi) = schema.lsis.iter().find(|l| l.name == idx) {
        return Ok(Cow::Owned(KeySchema {
            partition_key: schema.key_schema.partition_key.clone(),
            sort_key: Some(lsi.sort_key.clone()),
        }));
    }
    if let Some(gsi) = schema.gsis.iter().find(|g| g.name == idx) {
        return Ok(Cow::Borrowed(&gsi.key_schema));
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
