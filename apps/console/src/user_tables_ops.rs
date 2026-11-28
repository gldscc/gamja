#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space Table & Vector operations for `gamja-console`.

pub use crate::user_table_codec::CreateUserTableRequest;

use crate::{
    table_view::{TableOverviewView, collect_table_observability, models::build_table_view},
    user_table_codec::{
        build_schema_from_req, client_for_key, decode_cursor, encode_cursor, item_to_json,
        json_to_item, json_to_table_key, parse_key_scalar_str, primary_table_client,
    },
};
use auth::rbac::range::EffectiveRule;
use contracts::table::{
    DeleteItemReq, GetItemReq, KeyCondition, MAX_QUERY_LIMIT, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PutItemReq, QueryReq, ReturnValues, ScanReq, TableKey, TableName,
    TablePort, TableSchema, UpdateExpr, UpdateItemReq, validate_item,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{
    AgentPool, ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
};

#[derive(Debug)]
pub enum TableOpError {
    Forbidden(&'static str),
    Core(Error),
}

impl From<Error> for TableOpError {
    fn from(err: Error) -> Self {
        Self::Core(err)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct UserTablesResponse {
    pub tables: Vec<TableOverviewView>,
    pub can_create: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableItemsQueryRequest {
    pub mode: String,
    #[serde(default)]
    pub pk: Option<String>,
    #[serde(default)]
    pub sk: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TableItemsResponse {
    pub items: Vec<Value>,
    pub count: usize,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutUserTableItemRequest {
    pub item: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserTableItemRequest {
    pub key: Value,
    pub updates: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserTableItemRequest {
    pub key: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

pub fn eval_effective_rules(
    rules: &[EffectiveRule],
    resource: &str,
    action: &str,
    object: &str,
) -> bool {
    let mut allowed = false;
    for rule in rules {
        if glob_match(&rule.resource, resource)
            && glob_match(&rule.action, action)
            && glob_match(&rule.object, object)
        {
            if rule.effect == "deny" {
                return false;
            }
            if rule.effect == "allow" {
                allowed = true;
            }
        }
    }
    allowed
}

pub fn rules_can_attempt(rules: &[EffectiveRule], resource: &str, action: &str) -> bool {
    let mut allow = false;
    for rule in rules {
        if glob_match(&rule.resource, resource) && glob_match(&rule.action, action) {
            if rule.effect == "deny" && rule.object == "*" {
                return false;
            }
            if rule.effect == "allow" {
                allow = true;
            }
        }
    }
    allow
}

pub fn glob_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p = pattern.as_bytes();
    let s = value.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            retry = si;
        } else if let Some(st) = star {
            pi = st + 1;
            retry += 1;
            si = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn authorize_table_access(
    principal: &str,
    is_admin: bool,
    rbac_configured: bool,
    rules: &[EffectiveRule],
    table_name: &str,
    action: &str,
    owner: Option<&str>,
) -> std::result::Result<(), TableOpError> {
    if is_admin {
        if rbac_configured
            && !rules.is_empty()
            && !eval_effective_rules(rules, "tables", action, table_name)
        {
            return Err(TableOpError::Forbidden("table access denied by RBAC"));
        }
        return Ok(());
    }
    if let Some(table_owner) = owner
        && table_owner != principal
    {
        return Err(TableOpError::Forbidden("cross-tenant table access denied"));
    }
    if rbac_configured {
        if eval_effective_rules(rules, "tables", action, table_name) {
            return Ok(());
        }
        if owner == Some(principal) && eval_effective_rules(rules, "tables", "create", table_name) {
            return Ok(());
        }
        return Err(TableOpError::Forbidden("table access denied by RBAC"));
    }
    if owner == Some(principal) || is_principal_prefixed(principal, table_name) {
        return Ok(());
    }
    Err(TableOpError::Forbidden("table access denied"))
}

fn is_principal_prefixed(principal: &str, resource_name: &str) -> bool {
    let clean: String = principal
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    !clean.is_empty()
        && (resource_name.starts_with(&format!("{clean}-"))
            || resource_name.starts_with(&format!("{clean}_")))
}

pub fn list_scoped_tables(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    principal: &str,
    is_admin: bool,
    rbac_configured: bool,
    rules: &[EffectiveRule],
    owners: &BTreeMap<String, String>,
) -> UserTablesResponse {
    let (mut tables, _) = collect_table_observability(pool, controller, &[], &BTreeMap::new());
    tables.retain(|t| {
        let owner = owners.get(&t.name).map(String::as_str);
        authorize_table_access(
            principal,
            is_admin,
            rbac_configured,
            rules,
            &t.name,
            "get",
            owner,
        )
        .is_ok()
    });
    let can_create = controller.is_some()
        && (is_admin
            || (rbac_configured && rules_can_attempt(rules, "tables", "create"))
            || !rbac_configured);
    UserTablesResponse { tables, can_create }
}

pub fn create_user_table(
    controller: Option<&ControllerClient>,
    req: CreateUserTableRequest,
) -> std::result::Result<TableOverviewView, TableOpError> {
    let ctrl = controller.ok_or_else(|| {
        TableOpError::Core(Error::ResourceExhausted(
            "gamja-controller unavailable for table creation".into(),
        ))
    })?;
    let schema = build_schema_from_req(req)?;
    let reply = ctrl.create_table(&CreateTableRequest {
        schema,
        initial_partitions: 1,
    })?;
    Ok(build_table_view(reply.schema, Some(&reply.directory), None))
}

pub fn delete_user_table(
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> std::result::Result<(), TableOpError> {
    TableName::validate_str(table_name)?;
    let ctrl = controller.ok_or_else(|| {
        TableOpError::Core(Error::ResourceExhausted(
            "gamja-controller unavailable for table deletion".into(),
        ))
    })?;
    let _ = ctrl.delete_table(&DeleteTableRequest::by_name(table_name))?;
    Ok(())
}

pub fn resolve_table(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> Result<(TableSchema, Option<PartitionDirectorySnapshot>)> {
    let parsed = TableName::parse(table_name)?;
    if let Some(ctrl) = controller {
        let reply = ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))?;
        return Ok((reply.schema, Some(reply.directory)));
    }
    let client = pool.table_client()?;
    let schema = client.get_table_schema_by_name(&parsed)?;
    let dir = client.get_directory(schema.id).ok();
    Ok((schema, dir))
}

pub fn query_table_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: TableItemsQueryRequest,
) -> Result<TableItemsResponse> {
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let limit = req.limit.unwrap_or(100);
    if limit == 0 || limit > MAX_QUERY_LIMIT {
        return Err(Error::InvalidArgument("limit must be within 1..=1024"));
    }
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
            "query mode must be 'get', 'query', or 'scan'",
        )),
    }
}

fn run_get_item(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
) -> Result<TableItemsResponse> {
    let pk_raw = req
        .pk
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument("get mode requires pk"))?;
    let pk = parse_key_scalar_str(pk_raw, schema.key_schema.partition_key.kind)?;
    let sk = match (&schema.key_schema.sort_key, req.sk.as_deref()) {
        (Some(sk_attr), Some(raw)) if !raw.trim().is_empty() => {
            Some(parse_key_scalar_str(raw.trim(), sk_attr.kind)?)
        }
        (Some(_), _) => return Err(Error::InvalidArgument("get mode requires sort key")),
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
    let pk_raw = req
        .pk
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument("query mode requires pk"))?;
    let pk_scalar = parse_key_scalar_str(pk_raw, schema.key_schema.partition_key.kind)?;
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
    let items: Vec<Value> = resp.items.into_iter().map(item_to_json).collect();
    let count = items.len();
    let next_cursor = resp
        .last_evaluated_key
        .as_ref()
        .map(encode_cursor)
        .transpose()?;
    Ok(TableItemsResponse {
        items,
        count,
        next_cursor,
    })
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
    let items: Vec<Value> = resp.items.into_iter().map(item_to_json).collect();
    let count = items.len();
    let next_cursor = resp
        .last_evaluated_key
        .as_ref()
        .map(encode_cursor)
        .transpose()?;
    Ok(TableItemsResponse {
        items,
        count,
        next_cursor,
    })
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
