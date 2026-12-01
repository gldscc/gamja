//! Read-only Table & Vector observability aggregation for `gamja-console`.
//!
//! Combines `ControllerClient` (`list_tables`, `describe_table`), `:7000` `TablePort::table_metrics`,
//! and structured authenticated `AgentTelemetry::table` payloads into [`TableOverviewView`] and
//! [`TableClusterTelemetry`].

pub mod models;
pub mod query;
#[cfg(test)]
mod tests;

pub use models::{
    TableClusterTelemetry, TableKeyAttrView, TableMetricsView, TableMultiVectorIndexView,
    TableOverviewView, TablePartitionView, TablePayloadIndexView, TableSecondaryIndexView,
    TableSparseIndexView, TableVectorIndexView,
};
pub use query::{
    ConsoleHybridSearchRequest, ConsoleHybridSearchResponse, ConsoleMultiVecSearchRequest,
    ConsoleMultiVecSearchResponse, execute_hybrid_search, execute_multivec_search,
};

use contracts::{
    agent::AgentTelemetry,
    table::{
        PartitionDirectoryPort, PartitionDirectorySnapshot, TableId, TableMetricsSnapshot,
        TablePort, TableTelemetrySummary,
    },
};
use models::build_table_view;
use std::collections::{BTreeMap, BTreeSet};
use transport::{
    AgentPool, ControllerClient, DescribeTableRequest, ListTablesRequest, TableClient,
};

const MAX_CONSOLE_TABLES: usize = 32;

/// Collect bounded Table & Vector observability across controller, `:7000` TablePort,
/// and structured mTLS `AgentTelemetry` payloads already fetched from live agents.
pub fn collect_table_observability(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    agent_telemetry: &[AgentTelemetry],
    group_leaders: &BTreeMap<String, String>,
) -> (Vec<TableOverviewView>, Option<TableClusterTelemetry>) {
    let (summary, discovered_ids) = aggregate_agent_table_telemetry(agent_telemetry);
    let tables = if let Some(ctrl) = controller {
        collect_from_controller(pool, ctrl, group_leaders)
    } else {
        collect_from_direct_agent(pool, &discovered_ids)
    };
    let telemetry = merge_telemetry(summary, &tables);
    (tables, telemetry)
}

/// Aggregates structured `AgentTelemetry::table` payloads across agents and extracts
/// unique persisted table IDs for direct-agent schema discovery.
pub(crate) fn aggregate_agent_table_telemetry(
    agent_telemetry: &[AgentTelemetry],
) -> (Option<TableClusterTelemetry>, Vec<u64>) {
    let mut table_ids = BTreeSet::new();
    let summaries: Vec<&TableTelemetrySummary> = agent_telemetry
        .iter()
        .filter_map(|tel| tel.table.as_ref())
        .collect();
    for summary in &summaries {
        for row in &summary.tables {
            let id = row.table_id.get();
            if id > 0 {
                table_ids.insert(id);
            }
        }
    }
    let aggregated = TableTelemetrySummary::aggregate_cluster(summaries);
    (aggregated, table_ids.into_iter().collect())
}

fn collect_from_controller(
    pool: &AgentPool,
    ctrl: &ControllerClient,
    group_leaders: &BTreeMap<String, String>,
) -> Vec<TableOverviewView> {
    let mut schemas = Vec::new();
    let mut cursor: Option<String> = None;
    while schemas.len() < MAX_CONSOLE_TABLES {
        let remaining = MAX_CONSOLE_TABLES - schemas.len();
        let req = ListTablesRequest {
            exclusive_start_table_name: cursor.take(),
            limit: remaining.min(100),
        };
        let Ok(reply) = ctrl.list_tables(&req) else {
            break;
        };
        if reply.tables.is_empty() {
            break;
        }
        schemas.extend(reply.tables);
        if let Some(next) = reply.last_evaluated_table_name {
            cursor = Some(next);
        } else {
            break;
        }
    }
    schemas.truncate(MAX_CONSOLE_TABLES);

    let mut out = Vec::with_capacity(schemas.len());
    for schema in schemas {
        let dir = ctrl
            .describe_table(&DescribeTableRequest::by_id(schema.id))
            .ok()
            .map(|r| r.directory);
        let metrics = dir
            .as_ref()
            .and_then(|d| collect_table_metrics(pool, schema.id, d, group_leaders))
            .or_else(|| direct_table_metrics(pool, schema.id));
        out.push(build_table_view(schema, dir.as_ref(), metrics));
    }
    out
}

fn collect_from_direct_agent(pool: &AgentPool, discovered_ids: &[u64]) -> Vec<TableOverviewView> {
    if discovered_ids.is_empty() {
        return Vec::new();
    }
    let Ok(client) = pool.table_client() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &id in discovered_ids.iter().take(MAX_CONSOLE_TABLES) {
        let tid = TableId(id);
        let Ok(schema) = client.get_table_schema(tid) else {
            continue;
        };
        let dir = client.get_directory(tid).ok();
        let metrics = client.table_metrics(tid).ok();
        out.push(build_table_view(schema, dir.as_ref(), metrics));
    }
    out
}

fn collect_table_metrics(
    pool: &AgentPool,
    table_id: TableId,
    dir: &PartitionDirectorySnapshot,
    group_leaders: &BTreeMap<String, String>,
) -> Option<TableMetricsSnapshot> {
    let mut seen_groups = BTreeSet::new();
    let mut seen_nodes = BTreeSet::new();
    let mut combined: Option<TableMetricsSnapshot> = None;

    for part in &dir.partitions {
        if !seen_groups.insert(part.group_id) {
            continue;
        }
        let group_hex = part.group_id.to_hex();
        if let Some(leader_node) = group_leaders.get(&group_hex)
            && !seen_nodes.insert(leader_node.clone())
        {
            continue;
        }
        let Ok(client) = pool.table_client_for_group(part.group_id) else {
            continue;
        };
        let Ok(snap) = client.table_metrics(table_id) else {
            continue;
        };
        combined = Some(match combined {
            None => snap,
            Some(cur) => add_metrics(cur, snap),
        });
    }
    combined
}

fn direct_table_metrics(pool: &AgentPool, table_id: TableId) -> Option<TableMetricsSnapshot> {
    let client: TableClient = pool.table_client().ok()?;
    client.table_metrics(table_id).ok()
}

fn add_metrics(mut a: TableMetricsSnapshot, b: TableMetricsSnapshot) -> TableMetricsSnapshot {
    a.item_count = a.item_count.saturating_add(b.item_count);
    a.total_bytes = a.total_bytes.saturating_add(b.total_bytes);
    a.read_ops_total = a.read_ops_total.saturating_add(b.read_ops_total);
    a.write_ops_total = a.write_ops_total.saturating_add(b.write_ops_total);
    a.vector_queries_total = a
        .vector_queries_total
        .saturating_add(b.vector_queries_total);
    a.cdc_events_pending = a.cdc_events_pending.saturating_add(b.cdc_events_pending);
    a.captured_at_ms = a.captured_at_ms.max(b.captured_at_ms);
    a
}

fn merge_telemetry(
    structured: Option<TableClusterTelemetry>,
    tables: &[TableOverviewView],
) -> Option<TableClusterTelemetry> {
    if structured.is_none() && tables.is_empty() {
        return None;
    }
    let mut out = structured.unwrap_or_default();
    let mut has_rpc_metrics = false;
    let mut sum_items = 0u64;
    let mut sum_bytes = 0u64;
    let mut sum_reads = 0u64;
    let mut sum_writes = 0u64;
    let mut sum_vqueries = 0u64;
    let mut sum_cdc = 0u64;

    for t in tables {
        if let Some(v) = t.metrics.item_count {
            has_rpc_metrics = true;
            sum_items = sum_items.saturating_add(v);
        }
        if let Some(v) = t.metrics.total_bytes {
            has_rpc_metrics = true;
            sum_bytes = sum_bytes.saturating_add(v);
        }
        if let Some(v) = t.metrics.read_ops_total {
            has_rpc_metrics = true;
            sum_reads = sum_reads.saturating_add(v);
        }
        if let Some(v) = t.metrics.write_ops_total {
            has_rpc_metrics = true;
            sum_writes = sum_writes.saturating_add(v);
        }
        if let Some(v) = t.metrics.vector_queries_total {
            has_rpc_metrics = true;
            sum_vqueries = sum_vqueries.saturating_add(v);
        }
        if let Some(v) = t.metrics.cdc_events_pending {
            has_rpc_metrics = true;
            sum_cdc = sum_cdc.saturating_add(v);
        }
    }

    if has_rpc_metrics {
        if out.items_total == 0 {
            out.items_total = sum_items;
        }
        if out.total_bytes == 0 {
            out.total_bytes = sum_bytes;
        }
        if out.read_ops_total == 0 {
            out.read_ops_total = sum_reads;
        }
        if out.write_ops_total == 0 {
            out.write_ops_total = sum_writes;
        }
        if out.vector_queries_total == 0 {
            out.vector_queries_total = sum_vqueries;
        }
        if out.cdc_events_pending == 0 {
            out.cdc_events_pending = sum_cdc;
        }
    }

    Some(out)
}
