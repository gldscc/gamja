#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space Table & Vector operations for `gamja-console`.

mod catalog;
mod items;

pub use crate::user_table_codec::CreateUserTableRequest;
pub use catalog::{
    ScopedTableQuery, create_user_table, delete_user_table, list_scoped_tables, resolve_table,
};
pub use items::{delete_table_item, put_table_item, query_table_items, update_table_item};

use crate::shared::auth_gate;
use auth::rbac::range::EffectiveRule;
use model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
    pub tables: Vec<crate::table_view::TableOverviewView>,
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
    #[serde(default, rename = "as_of_ms")]
    pub _as_of_ms: Option<u64>,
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
    #[serde(default, rename = "as_of_ms")]
    pub _as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserTableItemRequest {
    pub key: Value,
    pub updates: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default, rename = "as_of_ms")]
    pub _as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserTableItemRequest {
    pub key: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default, rename = "as_of_ms")]
    pub _as_of_ms: Option<u64>,
}

pub fn eval_effective_rules(
    rules: &[EffectiveRule],
    resource: &str,
    action: &str,
    object: &str,
) -> bool {
    auth_gate::eval_effective_rules(rules, resource, action, object)
}

pub fn rules_can_attempt(rules: &[EffectiveRule], resource: &str, action: &str) -> bool {
    auth_gate::rules_can_attempt(rules, resource, action)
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
