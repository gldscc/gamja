//! User Table catalog CRUD and schema resolution.

use super::CreateUserTableRequest;
use crate::{
    shared::error_mapper::{ApiResult, UserApiError},
    table_view::{TableOverviewView, collect_table_observability, models::build_table_view},
    user_table_codec::build_schema_from_req,
};
use contracts::table::{
    PartitionDirectoryPort, PartitionDirectorySnapshot, TableName, TableSchema,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use transport::{
    AgentPool, ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
};

pub fn list_all_tables(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
) -> Vec<TableOverviewView> {
    let (tables, _) = collect_table_observability(pool, controller, &[], &BTreeMap::new());
    tables
}

pub fn create_user_table(
    controller: Option<&ControllerClient>,
    req: CreateUserTableRequest,
) -> ApiResult<TableOverviewView> {
    let ctrl = controller.ok_or_else(|| {
        UserApiError::Core(Error::ResourceExhausted(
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

pub fn delete_user_table(controller: Option<&ControllerClient>, table_name: &str) -> ApiResult<()> {
    TableName::validate_str(table_name)?;
    let ctrl = controller.ok_or_else(|| {
        UserApiError::Core(Error::ResourceExhausted(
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
    if contracts::table::is_platform_table_name(table_name) {
        return Err(Error::Unauthorized);
    }
    let parsed = TableName::parse(table_name)?;
    let (schema, dir) = if let Some(ctrl) = controller {
        let reply = ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))?;
        (reply.schema, Some(reply.directory))
    } else {
        let client = pool.table_client()?;
        let schema = client.get_table_schema_by_name(&parsed)?;
        let dir = client.get_directory(schema.id).ok();
        (schema, dir)
    };
    if schema.is_platform_managed() {
        return Err(Error::Unauthorized);
    }
    Ok((schema, dir))
}
