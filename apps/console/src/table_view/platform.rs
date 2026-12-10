#![forbid(unsafe_code)]
//! Admin-only `_gamja.<service>.<table>` platform-managed table listing and inspection.

use super::{
    TableOverviewView, aggregate_agent_table_telemetry, collect_direct_filtered,
    collect_from_controller, collect_table_metrics, models::build_table_view,
};
use contracts::{
    agent::AgentAdmin,
    table::{PartitionDirectoryPort, TableName},
};
use transport::{AgentPool, ControllerClient, DescribeTableRequest, ListTablesScope};

/// Lists `_gamja.<service>.<table>` platform-managed tables for Root Admin inspection.
pub(crate) fn collect_platform_tables(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
) -> Vec<TableOverviewView> {
    if let Some(ctrl) = controller {
        return collect_from_controller(pool, ctrl, ListTablesScope::PlatformOnly);
    }
    let Ok(agent) = pool.agent_client() else {
        return Vec::new();
    };
    let Ok(tel) = agent.telemetry() else {
        return Vec::new();
    };
    let (_, ids) = aggregate_agent_table_telemetry(&[tel]);
    collect_direct_filtered(pool, &ids, true)
}

/// Fetches a single `_gamja.<service>.<table>` platform-managed table view by name.
pub(crate) fn inspect_platform_table(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> model::Result<TableOverviewView> {
    let service = table_name
        .strip_prefix(contracts::table::PLATFORM_TABLE_PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .and_then(|(svc, _)| contracts::table::PlatformService::parse(svc).ok())
        .ok_or_else(|| {
            model::Error::InvalidArgument(
                "platform table name must start with '_gamja.<service>.'".into(),
            )
        })?;
    contracts::table::validate_platform_table_name(service, table_name)?;
    let parsed = TableName::parse(table_name)?;
    let (schema, dir) = if let Some(ctrl) = controller {
        let desc = ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))?;
        (desc.schema, Some(desc.directory))
    } else {
        let client = pool.platform_table_client()?;
        let schema = client.get_table_schema_by_name(&parsed)?;
        let dir = client.get_directory(schema.id).ok();
        (schema, dir)
    };
    if !schema.is_platform_managed() {
        return Err(model::Error::NotFound);
    }
    let metrics = collect_table_metrics(pool, schema.id, true, dir.as_ref());
    Ok(build_table_view(schema, dir.as_ref(), metrics))
}
