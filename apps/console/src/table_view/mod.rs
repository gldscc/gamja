//! Read-only Table & Vector observability aggregation for `gamja-console`.
//!
//! Combines `ControllerClient` (`list_tables`, `describe_table`), `:7000` `TablePort::table_metrics`,
//! and structured authenticated `AgentTelemetry::table` payloads into [`TableOverviewView`] and
//! [`TableClusterTelemetry`].

pub mod models;
pub mod query;
#[cfg(test)]
mod tests;

pub use models::{TableClusterTelemetry, TableOverviewView};
pub use query::{
    HybridSearchReq, MultiVecSearchReq, execute_hybrid_search, execute_multivec_search,
};

use contracts::{
    agent::{AgentAdmin, AgentTelemetry},
    replication::ReplicaGroupId,
    table::{
        PartitionDirectoryPort, PartitionDirectorySnapshot, TableId, TableMetricsSnapshot,
        TableName, TablePort, TableSchema, TableTelemetrySummary,
    },
};
use model::exec::global_fanout_pool;
use models::build_table_view;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::{
    AgentPool, ControllerClient, DescribeTableRequest, ListTablesRequest, ListTablesScope,
    TableClient,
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

fn list_bounded_schemas(ctrl: &ControllerClient, scope: ListTablesScope) -> Vec<TableSchema> {
    let mut schemas = Vec::new();
    let mut cursor: Option<String> = None;
    let wants_platform = scope == ListTablesScope::PlatformOnly;
    while schemas.len() < MAX_CONSOLE_TABLES {
        let remaining = MAX_CONSOLE_TABLES - schemas.len();
        let req = ListTablesRequest {
            exclusive_start_table_name: cursor.take(),
            limit: remaining.min(100),
            scope,
        };
        let Ok(reply) = ctrl.list_tables(&req) else {
            break;
        };
        if reply.tables.is_empty() {
            break;
        }
        schemas.extend(reply.tables.into_iter().filter(|s| {
            scope == ListTablesScope::All || s.is_platform_managed() == wants_platform
        }));
        if let Some(next) = reply.last_evaluated_table_name {
            cursor = Some(next);
        } else {
            break;
        }
    }
    schemas.truncate(MAX_CONSOLE_TABLES);
    schemas
}

fn collect_from_controller(
    pool: &AgentPool,
    ctrl: &ControllerClient,
    group_leaders: &BTreeMap<String, String>,
) -> Vec<TableOverviewView> {
    let schemas = list_bounded_schemas(ctrl, ListTablesScope::UserOnly);
    collect_views_for_schemas(pool, ctrl, schemas, group_leaders)
}

fn collect_views_for_schemas(
    pool: &AgentPool,
    ctrl: &ControllerClient,
    schemas: Vec<TableSchema>,
    group_leaders: &BTreeMap<String, String>,
) -> Vec<TableOverviewView> {
    let ctrl = ctrl.clone();
    let pool = pool.clone();
    let group_leaders = Arc::new(group_leaders.clone());
    global_fanout_pool()
        .map(schemas, move |schema| {
            let dir = ctrl
                .describe_table(&DescribeTableRequest::by_id(schema.id))
                .ok()
                .map(|r| r.directory);
            let metrics = dir
                .as_ref()
                .and_then(|d| {
                    collect_table_metrics(
                        &pool,
                        schema.id,
                        schema.is_platform_managed(),
                        d,
                        &group_leaders,
                    )
                })
                .or_else(|| direct_table_metrics(&pool, schema.id, schema.is_platform_managed()));
            build_table_view(schema, dir.as_ref(), metrics)
        })
        .unwrap_or_default()
}

fn collect_from_direct_agent(pool: &AgentPool, discovered_ids: &[u64]) -> Vec<TableOverviewView> {
    collect_direct_filtered(pool, discovered_ids, false)
}

fn collect_direct_filtered(
    pool: &AgentPool,
    discovered_ids: &[u64],
    want_platform: bool,
) -> Vec<TableOverviewView> {
    let ids: Vec<u64> = discovered_ids
        .iter()
        .copied()
        .take(MAX_CONSOLE_TABLES)
        .collect();
    if ids.is_empty() {
        return Vec::new();
    }
    let Ok(client) = (if want_platform {
        pool.platform_table_client()
    } else {
        pool.table_client()
    }) else {
        return Vec::new();
    };
    let views = global_fanout_pool()
        .map(ids, move |id| {
            let tid = TableId(id);
            let schema = client.get_table_schema(tid).ok()?;
            if schema.is_platform_managed() != want_platform {
                return None;
            }
            let dir = client.get_directory(tid).ok();
            let metrics = client.table_metrics(tid).ok();
            Some(build_table_view(schema, dir.as_ref(), metrics))
        })
        .unwrap_or_default();
    views.into_iter().flatten().collect()
}

/// Lists `_gamja.<service>.<table>` platform-managed tables for Root Admin inspection.
pub(crate) fn collect_platform_tables(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
) -> Vec<TableOverviewView> {
    if let Some(ctrl) = controller {
        let schemas = list_bounded_schemas(ctrl, ListTablesScope::PlatformOnly);
        return collect_views_for_schemas(pool, ctrl, schemas, &BTreeMap::new());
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
    let metrics = dir
        .as_ref()
        .and_then(|d| collect_table_metrics(pool, schema.id, true, d, &BTreeMap::new()))
        .or_else(|| direct_table_metrics(pool, schema.id, true));
    Ok(build_table_view(schema, dir.as_ref(), metrics))
}

fn unique_leader_groups(
    dir: &PartitionDirectorySnapshot,
    group_leaders: &BTreeMap<String, String>,
) -> Vec<ReplicaGroupId> {
    let mut seen_groups = BTreeSet::new();
    let mut seen_nodes = BTreeSet::new();
    let mut target_groups = Vec::new();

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
        target_groups.push(part.group_id);
    }
    target_groups
}

fn collect_table_metrics(
    pool: &AgentPool,
    table_id: TableId,
    is_platform: bool,
    dir: &PartitionDirectorySnapshot,
    group_leaders: &BTreeMap<String, String>,
) -> Option<TableMetricsSnapshot> {
    let target_groups = unique_leader_groups(dir, group_leaders);
    let pool = pool.clone();
    let snaps = global_fanout_pool()
        .map(target_groups, move |group_id| {
            let client = pool.table_client_for_group(group_id).ok()?;
            let client = if is_platform {
                client.with_platform()
            } else {
                client
            };
            client.table_metrics(table_id).ok()
        })
        .ok()?;

    let mut combined: Option<TableMetricsSnapshot> = None;
    for snap in snaps.into_iter().flatten() {
        combined = Some(match combined {
            None => snap,
            Some(cur) => add_metrics(cur, snap),
        });
    }
    combined
}

fn direct_table_metrics(
    pool: &AgentPool,
    table_id: TableId,
    is_platform: bool,
) -> Option<TableMetricsSnapshot> {
    let client: TableClient = if is_platform {
        pool.platform_table_client().ok()?
    } else {
        pool.table_client().ok()?
    };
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
        if let Some(m) = t.metrics.0 {
            has_rpc_metrics = true;
            sum_items = sum_items.saturating_add(m.item_count);
            sum_bytes = sum_bytes.saturating_add(m.total_bytes);
            sum_reads = sum_reads.saturating_add(m.read_ops_total);
            sum_writes = sum_writes.saturating_add(m.write_ops_total);
            sum_vqueries = sum_vqueries.saturating_add(m.vector_queries_total);
            sum_cdc = sum_cdc.saturating_add(m.cdc_events_pending);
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

#[cfg(test)]
mod fanout_tests {
    use super::*;
    use contracts::{
        controller::ReplicaGroupRecord,
        replication::{AuthorityTerm, ReplicaId},
        table::{
            AbortTransactReq, AckCdcReq, AttributeType, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
            DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq,
            HybridQueryResp, KeyAttribute, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp,
            PartitionId, PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq,
            PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq,
            QueryResp, ScanReq, ScanResp, StreamConsumerPort, TableName, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
            VectorSearchPort,
        },
    };
    use model::{Error, Result};
    use parking_lot::{Condvar, Mutex};
    use std::{
        net::{Ipv4Addr, SocketAddr, TcpListener},
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex,
    };

    const TOKEN: &str = "console-table-fanout-test-token-32";

    struct MockBarrier {
        count: Mutex<usize>,
        cv: Condvar,
        target: usize,
    }

    impl MockBarrier {
        fn new(target: usize) -> Arc<Self> {
            Arc::new(Self {
                count: Mutex::new(0),
                cv: Condvar::new(),
                target,
            })
        }

        fn arrive_and_wait(&self) {
            let mut guard = self.count.lock();
            *guard += 1;
            self.cv.notify_all();
            while *guard < self.target {
                let res = self.cv.wait_for(&mut guard, Duration::from_secs(5));
                assert!(
                    !res.timed_out(),
                    "expected {} parallel tasks, only {} arrived",
                    self.target,
                    *guard
                );
            }
        }
    }

    struct StubTableNode {
        schemas: BTreeMap<TableId, TableSchema>,
        metrics: BTreeMap<TableId, TableMetricsSnapshot>,
        fail_dir: BTreeSet<TableId>,
        barrier: Option<Arc<MockBarrier>>,
        barrier_tables: BTreeSet<TableId>,
        metric_calls: AtomicUsize,
    }

    impl StubTableNode {
        fn new() -> Self {
            Self {
                schemas: BTreeMap::new(),
                metrics: BTreeMap::new(),
                fail_dir: BTreeSet::new(),
                barrier: None,
                barrier_tables: BTreeSet::new(),
                metric_calls: AtomicUsize::new(0),
            }
        }
    }

    impl TablePort for StubTableNode {
        fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
            Err(Error::NotFound)
        }
        fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
            Err(Error::NotFound)
        }
        fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
            Err(Error::NotFound)
        }
        fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
            Err(Error::NotFound)
        }
        fn query(&self, _: &QueryReq) -> Result<QueryResp> {
            Err(Error::NotFound)
        }
        fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
            Err(Error::NotFound)
        }
        fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
            Err(Error::NotFound)
        }
        fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
            Err(Error::NotFound)
        }
        fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
            Err(Error::NotFound)
        }
        fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            Err(Error::NotFound)
        }
        fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
            Ok(())
        }
        fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
            Ok(())
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.metric_calls.fetch_add(1, Ordering::AcqRel);
            if let Some(b) = &self.barrier
                && (self.barrier_tables.is_empty() || self.barrier_tables.contains(&table_id))
            {
                b.arrive_and_wait();
            }
            self.metrics.get(&table_id).copied().ok_or(Error::NotFound)
        }
    }

    impl VectorSearchPort for StubTableNode {
        fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
            Err(Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
            Err(Error::NotFound)
        }
        fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
            Err(Error::NotFound)
        }
        fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
            Err(Error::NotFound)
        }
    }

    impl StreamConsumerPort for StubTableNode {
        fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
            Err(Error::NotFound)
        }
        fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
            Ok(())
        }
    }

    impl PartitionDirectoryPort for StubTableNode {
        fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
            if let Some(b) = &self.barrier
                && self.barrier_tables.contains(&id)
            {
                b.arrive_and_wait();
            }
            self.schemas.get(&id).cloned().ok_or(Error::NotFound)
        }
        fn get_table_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
            Err(Error::NotFound)
        }
        fn get_directory(&self, id: TableId) -> Result<PartitionDirectorySnapshot> {
            if self.fail_dir.contains(&id) {
                return Err(Error::NotFound);
            }
            Ok(PartitionDirectorySnapshot {
                table_id: id,
                epoch: 1,
                partitions: vec![],
            })
        }
        fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
            Err(Error::NotFound)
        }
    }

    fn sample_schema(id: u64, name: &str) -> TableSchema {
        TableSchema {
            id: TableId(id),
            name: name.into(),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
        }
    }

    fn sample_metrics(id: u64, items: u64, bytes: u64, ts: u64) -> TableMetricsSnapshot {
        TableMetricsSnapshot {
            table_id: TableId(id),
            item_count: items,
            total_bytes: bytes,
            read_ops_total: items * 2,
            write_ops_total: items,
            vector_queries_total: 3,
            cdc_events_pending: 1,
            captured_at_ms: ts,
        }
    }

    fn closed_loopback_addr() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    fn collect_table_metrics_runs_parallel_deduped_and_survives_partial_failures() -> Result<()> {
        let tid = TableId(42);
        let barrier = MockBarrier::new(2);

        let mut node0 = StubTableNode::new();
        node0
            .metrics
            .insert(tid, sample_metrics(42, 10, 100, 1_000));
        node0.barrier = Some(Arc::clone(&barrier));
        let node0 = Arc::new(node0);

        let mut node1 = StubTableNode::new();
        node1
            .metrics
            .insert(tid, sample_metrics(42, 25, 250, 2_000));
        node1.barrier = Some(Arc::clone(&barrier));
        let node1 = Arc::new(node1);

        let mut node2 = StubTableNode::new();
        node2
            .metrics
            .insert(tid, sample_metrics(42, 999, 999, 9_999));
        let node2 = Arc::new(node2);

        let node_err = Arc::new(StubTableNode::new());

        let srv0 = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                node0.clone(),
                node0.clone(),
                node0.clone(),
            )),
        )?;
        let srv1 = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                node1.clone(),
                node1.clone(),
                node1.clone(),
            )),
        )?;
        let srv2 = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                node2.clone(),
                node2.clone(),
                node2.clone(),
            )),
        )?;
        let srv_err = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(TableServices::from_ports(
                node_err.clone(),
                node_err.clone(),
                node_err.clone(),
            )),
        )?;

        let g0 = ReplicaGroupId([1; 16]);
        let g1 = ReplicaGroupId([2; 16]);
        let g2 = ReplicaGroupId([3; 16]);
        let g_err = ReplicaGroupId([4; 16]);
        let g_dead = ReplicaGroupId([5; 16]);
        let reps: Vec<ReplicaId> = (1..=5).map(|i| ReplicaId([i; 16])).collect();
        let addrs = [
            srv0.address(),
            srv1.address(),
            srv2.address(),
            srv_err.address(),
            closed_loopback_addr(),
        ];
        let endpoints: Vec<AgentEndpoint> = reps
            .iter()
            .zip(addrs)
            .enumerate()
            .map(|(i, (rep, addr))| AgentEndpoint {
                node_id: format!("node-{i}"),
                replica_id: Some(*rep),
                address: addr,
                is_primary: i == 0,
                ready: true,
            })
            .collect();
        let groups: Vec<ReplicaGroupRecord> = [g0, g1, g2, g_err, g_dead]
            .into_iter()
            .zip(reps)
            .map(|(gid, rep)| ReplicaGroupRecord {
                group_id: gid,
                leader_replica: rep,
                term: AuthorityTerm(1),
                members: vec![rep],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            })
            .collect();

        let pool = AgentPool::new(endpoints.clone(), AgentPoolConfig::loopback(TOKEN))?;
        pool.replace_topology(1, endpoints, &groups)?;

        let empty_dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![],
        };
        assert!(collect_table_metrics(&pool, tid, false, &empty_dir, &BTreeMap::new()).is_none());

        let single_dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: None,
                group_id: g_err,
                epoch: 1,
            }],
        };
        assert!(collect_table_metrics(&pool, tid, false, &single_dir, &BTreeMap::new()).is_none());

        let mut group_leaders = BTreeMap::new();
        group_leaders.insert(g0.to_hex(), "node-0".into());
        group_leaders.insert(g2.to_hex(), "node-0".into());

        let multi_dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id: tid,
                    start_key: vec![],
                    end_key: Some(vec![1]),
                    group_id: g0,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id: tid,
                    start_key: vec![1],
                    end_key: Some(vec![2]),
                    group_id: g0,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(3),
                    table_id: tid,
                    start_key: vec![2],
                    end_key: Some(vec![3]),
                    group_id: g2,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(4),
                    table_id: tid,
                    start_key: vec![3],
                    end_key: Some(vec![4]),
                    group_id: g_err,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(5),
                    table_id: tid,
                    start_key: vec![4],
                    end_key: Some(vec![5]),
                    group_id: g_dead,
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(6),
                    table_id: tid,
                    start_key: vec![5],
                    end_key: None,
                    group_id: g1,
                    epoch: 1,
                },
            ],
        };

        let agg = collect_table_metrics(&pool, tid, false, &multi_dir, &group_leaders)
            .expect("healthy partition groups must aggregate despite failing/dead peers");
        assert_eq!(agg.item_count, 35);
        assert_eq!(agg.total_bytes, 350);
        assert_eq!(agg.captured_at_ms, 2_000);
        assert_eq!(node0.metric_calls.load(Ordering::Acquire), 1);
        assert_eq!(node1.metric_calls.load(Ordering::Acquire), 1);
        assert_eq!(node2.metric_calls.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[test]
    fn collect_from_direct_agent_preserves_order_and_handles_partial_errors() -> Result<()> {
        let barrier = MockBarrier::new(2);
        let mut node = StubTableNode::new();
        node.schemas.insert(TableId(1), sample_schema(1, "tbl-1"));
        node.schemas.insert(TableId(2), sample_schema(2, "tbl-2"));
        node.schemas.insert(TableId(3), sample_schema(3, "tbl-3"));
        node.metrics
            .insert(TableId(2), sample_metrics(2, 20, 200, 2_000));
        node.metrics
            .insert(TableId(3), sample_metrics(3, 30, 300, 3_000));
        node.fail_dir.insert(TableId(1));
        node.barrier = Some(Arc::clone(&barrier));
        node.barrier_tables.insert(TableId(3));
        node.barrier_tables.insert(TableId(2));
        let node = Arc::new(node);

        let srv = start_multiplex(
            ServerConfig::loopback(0, TOKEN),
            MultiplexServices::default().with_table(
                TableServices::from_ports(node.clone(), node.clone(), node.clone())
                    .with_directory(node),
            ),
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::loopback(TOKEN),
        )?;

        assert!(collect_from_direct_agent(&pool, &[]).is_empty());

        let single = collect_from_direct_agent(&pool, &[1]);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "tbl-1");

        let views = collect_from_direct_agent(&pool, &[3, 99, 1, 2]);
        let names: Vec<&str> = views.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["tbl-3", "tbl-1", "tbl-2"]);
        assert_eq!(views[0].metrics.0.unwrap().item_count, 30);
        assert!(views[1].metrics.0.is_none());
        assert_eq!(views[2].metrics.0.unwrap().item_count, 20);
        Ok(())
    }
}
