//! Lazy `dynamodb:LeadingKeys` partition-key extraction for DynamoDB JSON 1.0 requests.

use crate::{coordinator_2pc::PartitionExecutor, mapper::TargetOp};
use contracts::table::TableSchema;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Extract deduplicated partition key string values for `table_name` under `op`.
pub(crate) fn extract_for_table(
    op: TargetOp,
    table_name: &str,
    body: &Value,
    executor: &dyn PartitionExecutor,
) -> Vec<String> {
    let Ok(schema) = executor.resolve_schema(table_name) else {
        return Vec::new();
    };
    let Some(obj) = body.as_object() else {
        return Vec::new();
    };
    let mut keys = BTreeSet::new();
    match op {
        TargetOp::PutItem => {
            if let Some(item) = obj.get("Item").and_then(Value::as_object) {
                collect_pk(item, &schema.key_schema.partition_key.name, &mut keys);
            }
        }
        TargetOp::GetItem | TargetOp::UpdateItem | TargetOp::DeleteItem => {
            if let Some(key) = obj.get("Key").and_then(Value::as_object) {
                collect_pk(key, &schema.key_schema.partition_key.name, &mut keys);
            }
        }
        TargetOp::Query => extract_query_keys(obj, &schema, &mut keys),
        TargetOp::BatchGetItem => extract_batch_get_keys(obj, table_name, &schema, &mut keys),
        TargetOp::BatchWriteItem => extract_batch_write_keys(obj, table_name, &schema, &mut keys),
        TargetOp::TransactGetItems => {
            extract_transact_get_keys(obj, table_name, &schema, &mut keys)
        }
        TargetOp::TransactWriteItems => {
            extract_transact_write_keys(obj, table_name, &schema, &mut keys);
        }
        TargetOp::Scan
        | TargetOp::CreateTable
        | TargetOp::DescribeTable
        | TargetOp::ListTables
        | TargetOp::DeleteTable
        | TargetOp::QueryVectors
        | TargetOp::CompactVectors
        | TargetOp::HybridSearch
        | TargetOp::MultiVectorSearch => {}
    }
    keys.into_iter().collect()
}

fn collect_pk(map: &Map<String, Value>, pk_name: &str, out: &mut BTreeSet<String>) {
    if let Some(val) = map.get(pk_name)
        && let Some(scalar) = attr_json_to_key_string(val)
    {
        out.insert(scalar);
    }
}

fn attr_json_to_key_string(val: &Value) -> Option<String> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    for (tag, inner) in obj {
        if matches!(tag.as_str(), "S" | "N" | "B") {
            return inner.as_str().map(str::to_owned);
        }
    }
    None
}

fn effective_pk_name<'a>(schema: &'a TableSchema, index_name: Option<&str>) -> &'a str {
    if let Some(idx) = index_name
        && let Some(gsi) = schema.gsis.iter().find(|g| g.name == idx)
    {
        return &gsi.key_schema.partition_key.name;
    }
    &schema.key_schema.partition_key.name
}

fn extract_query_keys(obj: &Map<String, Value>, schema: &TableSchema, out: &mut BTreeSet<String>) {
    let index_name = obj.get("IndexName").and_then(Value::as_str);
    let pk_name = effective_pk_name(schema, index_name);

    if let Some(start_key) = obj.get("ExclusiveStartKey").and_then(Value::as_object) {
        collect_pk(start_key, pk_name, out);
    }

    let Some(expr) = obj.get("KeyConditionExpression").and_then(Value::as_str) else {
        return;
    };
    let names = obj
        .get("ExpressionAttributeNames")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.as_str(), s)))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let Some(values) = obj
        .get("ExpressionAttributeValues")
        .and_then(Value::as_object)
    else {
        return;
    };

    let mut idents = vec![pk_name];
    for (alias, target) in &names {
        if *target == pk_name {
            idents.push(*alias);
        }
    }

    for ident in idents {
        let mut search_from = 0;
        let bytes = expr.as_bytes();
        while let Some(rel) = expr[search_from..].find(ident) {
            let start = search_from + rel;
            let end = start + ident.len();
            if is_ident_boundary(bytes, start, end) {
                if let Some(rhs_token) = after_eq_placeholder(&expr[end..])
                    && let Some(val) = values.get(rhs_token)
                    && let Some(s) = attr_json_to_key_string(val)
                {
                    out.insert(s);
                } else if let Some(lhs_token) = before_eq_placeholder(&expr[..start])
                    && let Some(val) = values.get(lhs_token)
                    && let Some(s) = attr_json_to_key_string(val)
                {
                    out.insert(s);
                }
            }
            search_from = end;
        }
    }
}

fn is_ident_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before_ok =
        start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
    let after_ok =
        end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
    before_ok && after_ok
}

fn after_eq_placeholder(tail: &str) -> Option<&str> {
    let eq = tail.trim_start().strip_prefix('=')?;
    if eq.starts_with('=') {
        return None;
    }
    let rhs = eq.trim_start();
    let rest = rhs.strip_prefix(':')?;
    let len = 1 + rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    (len > 1).then(|| &rhs[..len])
}

fn before_eq_placeholder(head: &str) -> Option<&str> {
    let pre = head.trim_end().strip_suffix('=')?;
    if pre.ends_with(['<', '>', '!', '=']) {
        return None;
    }
    let lhs = pre.trim_end();
    let start = lhs.rfind(':')?;
    let token = &lhs[start..];
    (token.len() > 1
        && token[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(token)
}

fn extract_batch_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) {
    let Some(keys) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(|entry| entry.get("Keys"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for key in keys {
        if let Some(map) = key.as_object() {
            collect_pk(map, pk_name, out);
        }
    }
}

fn extract_batch_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) {
    let Some(ops) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(Value::as_array)
    else {
        return;
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for entry in ops {
        if let Some(item) = entry
            .get("PutRequest")
            .and_then(|r| r.get("Item"))
            .and_then(Value::as_object)
        {
            collect_pk(item, pk_name, out);
        }
        if let Some(key) = entry
            .get("DeleteRequest")
            .and_then(|r| r.get("Key"))
            .and_then(Value::as_object)
        {
            collect_pk(key, pk_name, out);
        }
    }
}

fn extract_transact_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return;
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for item in items {
        let Some(get) = item.get("Get").and_then(Value::as_object) else {
            continue;
        };
        if get.get("TableName").and_then(Value::as_str) == Some(table_name)
            && let Some(key) = get.get("Key").and_then(Value::as_object)
        {
            collect_pk(key, pk_name, out);
        }
    }
}

fn extract_transact_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return;
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for entry in items {
        let Some(map) = entry.as_object() else {
            continue;
        };
        for (kind, inner) in map {
            let Some(inner_obj) = inner.as_object() else {
                continue;
            };
            if inner_obj.get("TableName").and_then(Value::as_str) != Some(table_name) {
                continue;
            }
            let attr_field = if kind == "Put" { "Item" } else { "Key" };
            if let Some(attrs) = inner_obj.get(attr_field).and_then(Value::as_object) {
                collect_pk(attrs, pk_name, out);
            }
        }
    }
}
