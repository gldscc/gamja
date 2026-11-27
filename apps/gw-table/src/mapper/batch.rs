//! `BatchGetItem` and `BatchWriteItem` mappers for DynamoDB JSON 1.0.

use super::{as_obj, exec_for_key, opt_str};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{
        decode_attr_names, decode_item, decode_key, encode_item, encode_key, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, GetItemReq,
    TableId, TableKey, TableSchema,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

pub(super) fn handle_batch_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchGetItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchGetItem requires RequestItems"))?;

    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();
    let mut tables = Vec::with_capacity(req_items.len());

    for (table_name, entry_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let entry = entry_val
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchGet RequestItems entry must be object"))?;
        let keys_arr = entry
            .get("Keys")
            .and_then(Value::as_array)
            .ok_or_else(|| DynamoError::validation("BatchGet entry requires Keys"))?;
        let consistent_read = entry
            .get("ConsistentRead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        admission.admit_read(
            schema.id,
            schema.throughput,
            read_cost_rcu(consistent_read, 4096 * keys_arr.len().max(1)),
        )?;
        let keys = keys_arr
            .iter()
            .map(|k| decode_key(k, &schema.key_schema))
            .collect::<Result<Vec<_>, _>>()?;
        let table_id = schema.id;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchGetTableKeys {
            table_id,
            keys,
            consistent_read,
            projection_expr: opt_str(entry, "ProjectionExpression"),
            expr_attr_names: decode_attr_names(entry.get("ExpressionAttributeNames"))?,
        });
    }

    let req = BatchGetReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    let mut responses: Map<String, Value> = Map::new();
    let mut unprocessed: Map<String, Value> = Map::new();

    for mut entry in req.tables {
        let table_id = entry.table_id;
        let Some(name) = id_to_name.remove(&table_id) else {
            continue;
        };
        let schema = &schemas[&table_id];
        let dir = executor.directory(table_id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(table_id, p.id)?,
                None => executor.primary_port()?,
            };
            let sub = port
                .batch_get(&BatchGetReq {
                    tables: vec![entry],
                })
                .map_err(DynamoErrorMapper::from_model_error)?;
            let got = sub.tables.into_iter().next();
            let items: Vec<Value> = got
                .as_ref()
                .map(|g| {
                    g.items
                        .iter()
                        .map(|i| Value::Object(encode_item(i)))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(g) = got
                && !g.unprocessed_keys.is_empty()
            {
                let unp: Vec<Value> = g
                    .unprocessed_keys
                    .iter()
                    .map(|k| Value::Object(encode_key(k, &schema.key_schema)))
                    .collect();
                unprocessed.insert(name.clone(), serde_json::json!({ "Keys": unp }));
            }
            responses.insert(name, Value::Array(items));
        } else {
            let mut items = Vec::with_capacity(entry.keys.len());
            let mut keys_iter = entry.keys.into_iter().peekable();
            while let Some(key) = keys_iter.next() {
                let pk_bytes = key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?;
                let is_last = keys_iter.peek().is_none();
                let get_req = GetItemReq {
                    table_id,
                    key,
                    consistent_read: entry.consistent_read,
                    projection_expr: if is_last {
                        entry.projection_expr.take()
                    } else {
                        entry.projection_expr.clone()
                    },
                    expr_attr_names: if is_last {
                        std::mem::take(&mut entry.expr_attr_names)
                    } else {
                        entry.expr_attr_names.clone()
                    },
                };
                if let Some(it) =
                    exec_for_key(executor, table_id, &pk_bytes, |p| p.get_item(&get_req))?.item
                {
                    items.push(Value::Object(encode_item(&it)));
                }
            }
            responses.insert(name, Value::Array(items));
        }
    }

    Ok(serde_json::json!({
        "Responses": Value::Object(responses),
        "UnprocessedKeys": Value::Object(unprocessed),
    }))
}

pub(super) fn handle_batch_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchWriteItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchWriteItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());
    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();

    for (table_name, ops_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let ops_arr = ops_val
            .as_array()
            .ok_or_else(|| DynamoError::validation("BatchWrite entry must be an array"))?;
        let mut ops = Vec::with_capacity(ops_arr.len());
        let mut total_bytes = 0usize;

        for raw_op in ops_arr {
            let op_obj = raw_op
                .as_object()
                .ok_or_else(|| DynamoError::validation("BatchWrite op must be an object"))?;
            if let Some(put) = op_obj.get("PutRequest").and_then(Value::as_object) {
                let item_val = put
                    .get("Item")
                    .ok_or_else(|| DynamoError::validation("PutRequest requires Item"))?;
                let item = decode_item(item_val)?;
                let _ = TableKey::from_item(&item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?;
                total_bytes = total_bytes.saturating_add(estimate_item_bytes(&item));
                ops.push(BatchWriteOp::Put(item));
            } else if let Some(del) = op_obj.get("DeleteRequest").and_then(Value::as_object) {
                let key_val = del
                    .get("Key")
                    .ok_or_else(|| DynamoError::validation("DeleteRequest requires Key"))?;
                let key = decode_key(key_val, &schema.key_schema)?;
                total_bytes = total_bytes.saturating_add(1024);
                ops.push(BatchWriteOp::Delete(key));
            } else {
                return Err(DynamoError::validation(
                    "BatchWrite op must contain PutRequest or DeleteRequest",
                ));
            }
        }
        let table_id = schema.id;
        admission.admit_write(table_id, schema.throughput, write_cost_wcu(total_bytes))?;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchWriteTableOps { table_id, ops });
    }

    let req = BatchWriteReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    if req.tables.len() == 1 {
        let tid = req.tables[0].table_id;
        let dir = executor.directory(tid)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(tid, p.id)?,
                None => executor.primary_port()?,
            };
            let resp = port
                .batch_write(&req)
                .map_err(DynamoErrorMapper::from_model_error)?;
            return Ok(encode_unprocessed_writes(
                &resp.unprocessed,
                &mut id_to_name,
                &schemas,
            ));
        }
    }

    let mut grouped: BTreeMap<(TableId, contracts::table::PartitionId), Vec<BatchWriteOp>> =
        BTreeMap::new();
    for table_ops in req.tables {
        let schema = &schemas[&table_ops.table_id];
        for op in table_ops.ops {
            let pk_bytes = match &op {
                BatchWriteOp::Put(item) => TableKey::from_item(item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
                BatchWriteOp::Delete(key) => key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
            };
            let range = executor.route_key(table_ops.table_id, &pk_bytes)?;
            grouped
                .entry((table_ops.table_id, range.id))
                .or_default()
                .push(op);
        }
    }

    let mut unprocessed = Vec::new();
    for ((tid, pid), ops) in grouped {
        let port = executor.port_for_partition(tid, pid)?;
        let sub_req = BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        };
        let resp = port
            .batch_write(&sub_req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        unprocessed.extend(resp.unprocessed);
    }

    Ok(encode_unprocessed_writes(
        &unprocessed,
        &mut id_to_name,
        &schemas,
    ))
}

fn encode_unprocessed_writes(
    unprocessed: &[BatchWriteTableOps],
    id_to_name: &mut BTreeMap<TableId, String>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
) -> Value {
    let mut map = Map::new();
    for entry in unprocessed {
        if entry.ops.is_empty() {
            continue;
        }
        if let (Some(name), Some(schema)) = (
            id_to_name.remove(&entry.table_id),
            schemas.get(&entry.table_id),
        ) {
            let arr: Vec<Value> = entry
                .ops
                .iter()
                .map(|op| match op {
                    BatchWriteOp::Put(item) => serde_json::json!({
                        "PutRequest": { "Item": Value::Object(encode_item(item)) }
                    }),
                    BatchWriteOp::Delete(key) => serde_json::json!({
                        "DeleteRequest": { "Key": Value::Object(encode_key(key, &schema.key_schema)) }
                    }),
                })
                .collect();
            map.insert(name, Value::Array(arr));
        }
    }
    serde_json::json!({ "UnprocessedItems": Value::Object(map) })
}
