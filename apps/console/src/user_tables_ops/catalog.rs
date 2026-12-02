//! RBAC-scoped User Table catalog CRUD and schema resolution.

use super::{
    CreateUserTableRequest, TableOpError, UserTablesResponse, authorize_table_access,
    rules_can_attempt,
};
use crate::{
    table_view::{TableOverviewView, collect_table_observability, models::build_table_view},
    user_table_codec::build_schema_from_req,
};
use auth::rbac::range::EffectiveRule;
use contracts::table::{
    PartitionDirectoryPort, PartitionDirectorySnapshot, TableName, TableSchema,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use transport::{
    AgentPool, ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
};

/// Query scope and RBAC context for [`list_scoped_tables`].
pub struct ScopedTableQuery<'a> {
    pub pool: &'a AgentPool,
    pub controller: Option<&'a ControllerClient>,
    pub principal: &'a str,
    pub is_admin: bool,
    pub rbac_configured: bool,
    pub rules: &'a [EffectiveRule],
    pub owners: &'a BTreeMap<String, String>,
}

pub fn list_scoped_tables(query: &ScopedTableQuery<'_>) -> UserTablesResponse {
    let (mut tables, _) =
        collect_table_observability(query.pool, query.controller, &[], &BTreeMap::new());
    tables.retain(|t| {
        let owner = query.owners.get(&t.name).map(String::as_str);
        authorize_table_access(
            query.principal,
            query.is_admin,
            query.rbac_configured,
            query.rules,
            &t.name,
            "get",
            owner,
        )
        .is_ok()
    });
    let can_create = query.controller.is_some()
        && (query.is_admin
            || (query.rbac_configured && rules_can_attempt(query.rules, "tables", "create"))
            || !query.rbac_configured);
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
