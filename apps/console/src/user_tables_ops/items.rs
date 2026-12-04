//! User Table item get/query/scan/put/update/delete execution.

use super::{TableItemsQueryRequest, TableItemsResponse, resolve_table};
use crate::user_table_codec::{
    client_for_key, decode_cursor, encode_cursor, item_to_json, json_to_item, json_to_table_key,
    parse_key_scalar_str, primary_table_client,
};
use contracts::table::{
    AttributeType, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    PartitionDirectorySnapshot, PutItemReq, QueryReq, ReturnValues, ScanReq, TableKey, TablePort,
    TableSchema, UpdateExpr, UpdateItemReq, validate_item,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

pub fn query_table_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: TableItemsQueryRequest,
) -> Result<TableItemsResponse> {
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

    match req.mode.as_str() {
        "get" => run_get_item(pool, dir.as_ref(), &schema, &req),
        "query" => run_query_items(
            pool,
            dir.as_ref(),
            &schema,
            &req,
            limit,
            exclusive_start_key,
        ),
        "scan" => run_scan_items(pool, dir.as_ref(), &schema, limit, exclusive_start_key),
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
    let client = client_for_key(pool, dir, schema.id, &key)?;
    let resp = client.get_item(&GetItemReq {
        table_id: schema.id,
        key,
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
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
    limit: usize,
    exclusive_start_key: Option<TableKey>,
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
    let client = client_for_key(pool, dir, schema.id, &key_for_route)?;
    let resp = client.query(&QueryReq {
        table_id: schema.id,
        index_name: None,
        key_condition: KeyCondition {
            expression,
            expr_attr_names,
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        consistent_read: false,
        scan_index_forward: true,
        limit,
        exclusive_start_key,
    })?;
    build_items_response(resp.items, resp.last_evaluated_key)
}

fn run_scan_items(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    limit: usize,
    exclusive_start_key: Option<TableKey>,
) -> Result<TableItemsResponse> {
    let client = primary_table_client(pool, dir)?;
    let resp = client.scan(&ScanReq {
        table_id: schema.id,
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit,
        exclusive_start_key,
    })?;
    build_items_response(resp.items, resp.last_evaluated_key)
}

pub fn put_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    raw_item: Value,
) -> Result<Value> {
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let item = json_to_item(&raw_item, &schema)?;
    validate_item(&item)?;
    let key = TableKey::from_item(&item, &schema.key_schema)?;
    let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
    client.put_item(&PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(serde_json::json!({ "ok": true }))
}

pub fn update_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    raw_key: Value,
    raw_updates: Value,
) -> Result<Value> {
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&raw_key, &schema.key_schema)?;
    let updates_item = json_to_item(&raw_updates, &schema)?;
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
    let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
    let resp = client.update_item(&UpdateItemReq {
        table_id: schema.id,
        key,
        update,
        condition: None,
        return_values: ReturnValues::AllNew,
    })?;
    Ok(serde_json::json!({
        "ok": true,
        "attributes": resp.attributes.map(item_to_json),
    }))
}

pub fn delete_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    raw_key: Value,
) -> Result<Value> {
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = json_to_table_key(&raw_key, &schema.key_schema)?;
    let client = client_for_key(pool, dir.as_ref(), schema.id, &key)?;
    client.delete_item(&DeleteItemReq {
        table_id: schema.id,
        key,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(serde_json::json!({ "ok": true }))
}
