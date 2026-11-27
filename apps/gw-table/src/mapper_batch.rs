//! Batch, Scan, and TransactWriteItems mappers for DynamoDB JSON 1.0.

use crate::{
    admission::{TableAdmissionController, read_cost_rcu, transact_cost_wcu, write_cost_wcu},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo_json::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, encode_item, encode_key,
        estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorMapper},
    mapper::{as_obj, exec_for_key, opt_str, require_table_name},
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr,
    FilterExpr, GetItemReq, PartitionRange, ScanReq, ScanResp, TableId, TableKey, TableSchema,
    TransactWriteAction, TransactWriteReq, UpdateExpr,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) fn handle_scan(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "Scan")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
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
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        });
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, &schema.key_schema)?),
        None => None,
    };
    let req = ScanReq {
        table_id: schema.id,
        index_name: opt_str(obj, "IndexName"),
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        consistent_read,
        segment: obj.get("Segment").and_then(Value::as_u64).unwrap_or(0) as u32,
        total_segments: obj
            .get("TotalSegments")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32,
        limit,
        exclusive_start_key,
    };

    let dir = executor.directory(schema.id)?;
    let resp = if dir.partitions.len() <= 1 {
        let port = match dir.partitions.first() {
            Some(p) => executor.port_for_partition(schema.id, p.id)?,
            None => executor.primary_port()?,
        };
        port.scan(&req)
            .map_err(DynamoErrorMapper::from_model_error)?
    } else {
        scan_multi_partition(&req, &dir.partitions, executor)?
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
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, &schema.key_schema));
    }
    Ok(out)
}

fn scan_multi_partition(
    req: &ScanReq,
    partitions: &[PartitionRange],
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let start_idx = match &req.exclusive_start_key {
        Some(k) => {
            let pk = k
                .encode_partition_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            partitions.iter().position(|p| p.contains(&pk)).unwrap_or(0)
        }
        None => 0,
    };
    let mut items = Vec::new();
    let mut scanned_count = 0usize;
    let mut last_key = None;
    let mut cursor = req.exclusive_start_key.clone();

    for (offset, part) in partitions.iter().enumerate().skip(start_idx) {
        let remaining = req.limit.saturating_sub(items.len());
        if remaining == 0 {
            break;
        }
        let sub_req = ScanReq {
            limit: remaining,
            exclusive_start_key: if offset == start_idx {
                cursor.take()
            } else {
                None
            },
            ..req.clone()
        };
        let port = executor.port_for_partition(req.table_id, part.id)?;
        let sub = port
            .scan(&sub_req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        scanned_count = scanned_count.saturating_add(sub.scanned_count);
        items.extend(sub.items);
        if sub.last_evaluated_key.is_some() {
            last_key = sub.last_evaluated_key;
            break;
        }
        last_key = None;
    }

    Ok(ScanResp {
        items,
        last_evaluated_key: last_key,
        scanned_count,
    })
}

pub(crate) fn handle_batch_get(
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
        id_to_name.insert(schema.id, table_name.clone());
        schemas.insert(schema.id, schema.clone());
        tables.push(BatchGetTableKeys {
            table_id: schema.id,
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

    for entry in &req.tables {
        let name = &id_to_name[&entry.table_id];
        let schema = &schemas[&entry.table_id];
        let dir = executor.directory(entry.table_id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(entry.table_id, p.id)?,
                None => executor.primary_port()?,
            };
            let sub = port
                .batch_get(&BatchGetReq {
                    tables: vec![entry.clone()],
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
            responses.insert(name.clone(), Value::Array(items));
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
        } else {
            let mut items = Vec::new();
            for key in &entry.keys {
                let pk_bytes = key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?;
                let get_req = GetItemReq {
                    table_id: entry.table_id,
                    key: key.clone(),
                    consistent_read: entry.consistent_read,
                    projection_expr: entry.projection_expr.clone(),
                    expr_attr_names: entry.expr_attr_names.clone(),
                };
                if let Some(it) = exec_for_key(executor, entry.table_id, &pk_bytes, |p| {
                    p.get_item(&get_req)
                })?
                .item
                {
                    items.push(Value::Object(encode_item(&it)));
                }
            }
            responses.insert(name.clone(), Value::Array(items));
        }
    }

    Ok(serde_json::json!({
        "Responses": Value::Object(responses),
        "UnprocessedKeys": Value::Object(unprocessed),
    }))
}

pub(crate) fn handle_batch_write(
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
        admission.admit_write(schema.id, schema.throughput, write_cost_wcu(total_bytes))?;
        id_to_name.insert(schema.id, table_name.clone());
        schemas.insert(schema.id, schema.clone());
        tables.push(BatchWriteTableOps {
            table_id: schema.id,
            ops,
        });
    }

    let req = BatchWriteReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    let mut all_single_partition = true;
    for t in &req.tables {
        if executor.directory(t.table_id)?.partitions.len() > 1 {
            all_single_partition = false;
            break;
        }
    }

    if all_single_partition && req.tables.len() == 1 {
        let tid = req.tables[0].table_id;
        let dir = executor.directory(tid)?;
        let port = match dir.partitions.first() {
            Some(p) => executor.port_for_partition(tid, p.id)?,
            None => executor.primary_port()?,
        };
        let resp = port
            .batch_write(&req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        return Ok(encode_unprocessed_writes(
            &resp.unprocessed,
            &id_to_name,
            &schemas,
        ));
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
        &id_to_name,
        &schemas,
    ))
}

pub(crate) fn handle_transact_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    coordinator: &TransactCoordinator,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "TransactWriteItems")?;
    let client_request_token = opt_str(obj, "ClientRequestToken");
    let raw_items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation("TransactWriteItems requires TransactItems"))?;

    let mut actions = Vec::with_capacity(raw_items.len());
    let mut per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize, usize)> = BTreeMap::new();

    for entry in raw_items {
        let e = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem must be an object"))?;
        if e.len() != 1 {
            return Err(DynamoError::validation(
                "TransactItem must contain exactly one operation",
            ));
        }
        let Some((kind, inner)) = e.iter().next() else {
            return Err(DynamoError::validation(
                "TransactItem must contain exactly one operation",
            ));
        };
        let inner_obj = inner
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem operation must be an object"))?;
        let table_name = inner_obj
            .get("TableName")
            .and_then(Value::as_str)
            .ok_or_else(|| DynamoError::validation("TransactItem requires TableName"))?;
        let schema = executor.resolve_schema(table_name)?;

        let names = decode_attr_names(inner_obj.get("ExpressionAttributeNames"))?;
        let values = decode_attr_values(inner_obj.get("ExpressionAttributeValues"))?;
        let cond_opt = inner_obj
            .get("ConditionExpression")
            .and_then(Value::as_str)
            .map(|expr| ConditionExpr {
                expression: expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            });

        let (bytes, action) = match kind.as_str() {
            "ConditionCheck" => {
                let key = decode_key(
                    inner_obj
                        .get("Key")
                        .ok_or_else(|| DynamoError::validation("ConditionCheck requires Key"))?,
                    &schema.key_schema,
                )?;
                let condition = cond_opt.ok_or_else(|| {
                    DynamoError::validation("ConditionCheck requires ConditionExpression")
                })?;
                (
                    1024,
                    TransactWriteAction::ConditionCheck {
                        table_id: schema.id,
                        key,
                        condition,
                    },
                )
            }
            "Put" => {
                let item = decode_item(
                    inner_obj
                        .get("Item")
                        .ok_or_else(|| DynamoError::validation("Transact Put requires Item"))?,
                )?;
                let b = estimate_item_bytes(&item);
                (
                    b,
                    TransactWriteAction::Put {
                        table_id: schema.id,
                        item,
                        condition: cond_opt,
                    },
                )
            }
            "Update" => {
                let key = decode_key(
                    inner_obj
                        .get("Key")
                        .ok_or_else(|| DynamoError::validation("Transact Update requires Key"))?,
                    &schema.key_schema,
                )?;
                let update_expr = inner_obj
                    .get("UpdateExpression")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DynamoError::validation("Transact Update requires UpdateExpression")
                    })?;
                (
                    1024,
                    TransactWriteAction::Update {
                        table_id: schema.id,
                        key,
                        update: UpdateExpr {
                            expression: update_expr.to_owned(),
                            expr_attr_names: names,
                            expr_attr_values: values,
                        },
                        condition: cond_opt,
                    },
                )
            }
            "Delete" => {
                let key = decode_key(
                    inner_obj
                        .get("Key")
                        .ok_or_else(|| DynamoError::validation("Transact Delete requires Key"))?,
                    &schema.key_schema,
                )?;
                (
                    1024,
                    TransactWriteAction::Delete {
                        table_id: schema.id,
                        key,
                        condition: cond_opt,
                    },
                )
            }
            other => {
                return Err(DynamoError::validation(format!(
                    "unsupported TransactItem '{other}'"
                )));
            }
        };

        let slot = per_table_counts
            .entry(schema.id)
            .or_insert_with(|| (schema.clone(), 0, 0));
        slot.1 += 1;
        slot.2 = slot.2.saturating_add(bytes);
        actions.push(action);
    }

    for (tid, (schema, count, bytes)) in per_table_counts {
        admission.admit_write(tid, schema.throughput, transact_cost_wcu(count, bytes))?;
    }

    let req = TransactWriteReq {
        client_request_token,
        items: actions,
    };
    let _ = coordinator.execute(&req)?;
    Ok(serde_json::json!({}))
}

fn encode_unprocessed_writes(
    unprocessed: &[BatchWriteTableOps],
    id_to_name: &BTreeMap<TableId, String>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
) -> Value {
    let mut map = Map::new();
    for entry in unprocessed {
        if entry.ops.is_empty() {
            continue;
        }
        if let (Some(name), Some(schema)) = (
            id_to_name.get(&entry.table_id),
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
            map.insert(name.clone(), Value::Array(arr));
        }
    }
    serde_json::json!({ "UnprocessedItems": Value::Object(map) })
}
