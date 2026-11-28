//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, opt_str, require_table_name};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{decode_attr_names, decode_attr_values, decode_key, encode_item, encode_key},
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{FilterExpr, PartitionRange, ScanReq, ScanResp};
use serde_json::Value;

pub(super) fn handle_scan(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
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

    let resp = if let Some(ctx) = &branch_ctx {
        crate::branch::ensure_branch_port(executor.branch_port())?.scan_branch(&req, ctx)?
    } else {
        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(schema.id, p.id)?,
                None => executor.primary_port()?,
            };
            port.scan(&req)
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            scan_multi_partition(req, &dir.partitions, executor)?
        }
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
    mut req: ScanReq,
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
    let mut cursor = req.exclusive_start_key.take();
    let mut pending_req = Some(req);
    let last_offset = partitions.len().saturating_sub(1);

    for (offset, part) in partitions.iter().enumerate().skip(start_idx) {
        let remaining = pending_req
            .as_ref()
            .map_or(0, |r| r.limit.saturating_sub(items.len()));
        if remaining == 0 {
            break;
        }
        let Some(mut sub_req) = pending_req.take() else {
            break;
        };
        if offset < last_offset {
            pending_req = Some(sub_req.clone());
        }
        sub_req.limit = remaining;
        sub_req.exclusive_start_key = if offset == start_idx {
            cursor.take()
        } else {
            None
        };
        let port = executor.port_for_partition(sub_req.table_id, part.id)?;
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
