//! Read-only Table & Vector observability aggregation for `gamja-console`.
//!
//! Combines `ControllerClient` (`list_tables`, `describe_table`), `:7000` `TablePort::table_metrics`,
//! and bounded `:9090/metrics` Prometheus scrapes into [`TableOverviewView`] and
//! [`TableClusterTelemetry`]. Missing measurements remain `None` rather than fabricated zeros.

use crate::encode_hex;
use contracts::table::{
    DistanceMetric, PartitionDirectoryPort, PartitionDirectorySnapshot, Projection,
    QuantizationKind, TableId, TableMetricsSnapshot, TablePort, TableSchema,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};
use transport::{
    AgentPool, ControllerClient, DescribeTableRequest, ListTablesRequest, TableClient,
};

const MAX_CONSOLE_TABLES: usize = 32;
const MAX_PARTITIONS_PER_VIEW: usize = 64;
const MAX_METRICS_SCRAPE_BYTES: usize = 256 * 1024;
const METRICS_SCRAPE_TIMEOUT: Duration = Duration::from_millis(400);

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TableClusterTelemetry {
    pub read_ops_total: Option<u64>,
    pub write_ops_total: Option<u64>,
    pub read_errors_total: Option<u64>,
    pub write_errors_total: Option<u64>,
    pub vector_query_errors_total: Option<u64>,
    pub items_total: Option<u64>,
    pub total_bytes: Option<u64>,
    pub cdc_events_pending: Option<u64>,
    pub partition_splits_total: Option<u64>,
    pub vector_queries_total: Option<u64>,
    pub vector_recall_ratio: Option<f64>,
    pub vector_oversample: Option<u64>,
    pub vector_nprobe: Option<u64>,
    pub vector_segments: Option<u64>,
    pub vector_segment_bytes: Option<u64>,
    pub vector_compacted_delta_total: Option<u64>,
    pub vector_hot_extent_bytes: Option<u64>,
    pub vector_cold_lrc_range_bytes_total: Option<u64>,
    pub vector_cold_lrc_segment_bytes: Option<u64>,
    pub vector_cold_cache_hits_total: Option<u64>,
    pub vector_cold_cache_misses_total: Option<u64>,
    pub vector_spfresh_splits_total: Option<u64>,
    pub vector_spfresh_merges_total: Option<u64>,
    pub vector_rabitq4_fastscan_queries_total: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableKeyAttrView {
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSecondaryIndexView {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_key: Option<TableKeyAttrView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<TableKeyAttrView>,
    pub projection: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableVectorIndexView {
    pub name: String,
    pub vector_attr: String,
    pub dimension: u16,
    pub metric: String,
    pub quantization: String,
    pub nlist: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TablePartitionView {
    pub partition_id: u64,
    pub group_id: String,
    pub epoch: u64,
    pub start_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_key_hex: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableMetricsView {
    pub item_count: Option<u64>,
    pub total_bytes: Option<u64>,
    pub read_ops_total: Option<u64>,
    pub write_ops_total: Option<u64>,
    pub vector_queries_total: Option<u64>,
    pub cdc_events_pending: Option<u64>,
    pub captured_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableOverviewView {
    pub table_id: u64,
    pub name: String,
    pub partition_key: TableKeyAttrView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<TableKeyAttrView>,
    pub lsi_count: usize,
    pub gsi_count: usize,
    #[serde(default)]
    pub secondary_indexes: Vec<TableSecondaryIndexView>,
    #[serde(default)]
    pub vector_indexes: Vec<TableVectorIndexView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_attr: Option<String>,
    pub ttl_enabled: bool,
    pub read_capacity_units: u64,
    pub write_capacity_units: u64,
    pub directory_epoch: u64,
    pub partition_count: usize,
    #[serde(default)]
    pub partitions: Vec<TablePartitionView>,
    pub metrics: TableMetricsView,
    pub created_at_ms: u64,
}

/// Collect bounded Table & Vector observability across controller, `:7000` TablePort, and `:9090`.
pub fn collect_table_observability(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    agent_metrics_addrs: &[String],
    group_leaders: &BTreeMap<String, String>,
) -> (Vec<TableOverviewView>, Option<TableClusterTelemetry>) {
    let scraped = scrape_agent_table_metrics(agent_metrics_addrs);
    let tables = if let Some(ctrl) = controller {
        collect_from_controller(pool, ctrl, group_leaders)
    } else {
        collect_from_direct_agent(pool, &scraped.table_ids)
    };
    let telemetry = merge_telemetry(scraped.summary, &tables);
    (tables, telemetry)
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

fn build_table_view(
    schema: TableSchema,
    dir: Option<&PartitionDirectorySnapshot>,
    metrics: Option<TableMetricsSnapshot>,
) -> TableOverviewView {
    let mut secondary_indexes = Vec::with_capacity(schema.lsis.len() + schema.gsis.len());
    for lsi in &schema.lsis {
        secondary_indexes.push(TableSecondaryIndexView {
            name: lsi.name.clone(),
            kind: "LSI".to_owned(),
            partition_key: None,
            sort_key: Some(TableKeyAttrView {
                name: lsi.sort_key.name.clone(),
                kind: format!("{:?}", lsi.sort_key.kind),
            }),
            projection: format_projection(&lsi.projection),
        });
    }
    for gsi in &schema.gsis {
        secondary_indexes.push(TableSecondaryIndexView {
            name: gsi.name.clone(),
            kind: "GSI".to_owned(),
            partition_key: Some(TableKeyAttrView {
                name: gsi.key_schema.partition_key.name.clone(),
                kind: format!("{:?}", gsi.key_schema.partition_key.kind),
            }),
            sort_key: gsi.key_schema.sort_key.as_ref().map(|sk| TableKeyAttrView {
                name: sk.name.clone(),
                kind: format!("{:?}", sk.kind),
            }),
            projection: format_projection(&gsi.projection),
        });
    }

    let vector_indexes = schema
        .vector_indexes
        .iter()
        .map(|v| TableVectorIndexView {
            name: v.name.clone(),
            vector_attr: v.vector_attr.clone(),
            dimension: v.dimension,
            metric: format_metric(v.metric).to_owned(),
            quantization: format_quantization(v.quantization).to_owned(),
            nlist: v.nlist,
        })
        .collect();

    let (directory_epoch, partition_count, partitions) = match dir {
        Some(d) => {
            let count = d.partitions.len();
            let list = d
                .partitions
                .iter()
                .take(MAX_PARTITIONS_PER_VIEW)
                .map(|p| TablePartitionView {
                    partition_id: p.id.get(),
                    group_id: p.group_id.to_hex(),
                    epoch: p.epoch,
                    start_key_hex: encode_hex(&p.start_key),
                    end_key_hex: p.end_key.as_deref().map(encode_hex),
                })
                .collect();
            (d.epoch, count, list)
        }
        None => (0, 0, Vec::new()),
    };

    let metrics_view = match metrics {
        Some(m) => TableMetricsView {
            item_count: Some(m.item_count),
            total_bytes: Some(m.total_bytes),
            read_ops_total: Some(m.read_ops_total),
            write_ops_total: Some(m.write_ops_total),
            vector_queries_total: Some(m.vector_queries_total),
            cdc_events_pending: Some(m.cdc_events_pending),
            captured_at_ms: Some(m.captured_at_ms),
        },
        None => TableMetricsView::default(),
    };

    TableOverviewView {
        table_id: schema.id.get(),
        name: schema.name,
        partition_key: TableKeyAttrView {
            name: schema.key_schema.partition_key.name,
            kind: format!("{:?}", schema.key_schema.partition_key.kind),
        },
        sort_key: schema.key_schema.sort_key.map(|sk| TableKeyAttrView {
            name: sk.name,
            kind: format!("{:?}", sk.kind),
        }),
        lsi_count: schema.lsis.len(),
        gsi_count: schema.gsis.len(),
        secondary_indexes,
        vector_indexes,
        ttl_attr: schema.ttl.as_ref().map(|t| t.attr_name.clone()),
        ttl_enabled: schema.ttl.as_ref().is_some_and(|t| t.enabled),
        read_capacity_units: schema.throughput.read_capacity_units,
        write_capacity_units: schema.throughput.write_capacity_units,
        directory_epoch,
        partition_count,
        partitions,
        metrics: metrics_view,
        created_at_ms: schema.created_at_ms,
    }
}

fn format_projection(p: &Projection) -> String {
    match p {
        Projection::All => "ALL".to_owned(),
        Projection::KeysOnly => "KEYS_ONLY".to_owned(),
        Projection::Include(attrs) => format!("INCLUDE({})", attrs.join(", ")),
    }
}

fn format_metric(m: DistanceMetric) -> &'static str {
    match m {
        DistanceMetric::Cosine => "Cosine",
        DistanceMetric::Dot => "Dot",
        DistanceMetric::L2 => "L2",
    }
}

fn format_quantization(q: QuantizationKind) -> &'static str {
    match q {
        QuantizationKind::Float32 => "Float32",
        QuantizationKind::Float16 => "Float16",
        QuantizationKind::Int8Scalar => "Int8Scalar",
        QuantizationKind::RaBitQ4 => "RaBitQ4",
    }
}

struct ScrapedMetrics {
    summary: Option<TableClusterTelemetry>,
    table_ids: Vec<u64>,
}

fn scrape_agent_table_metrics(addrs: &[String]) -> ScrapedMetrics {
    let mut seen_addrs = BTreeSet::new();
    let mut table_ids = BTreeSet::new();
    let mut agg = TableClusterTelemetry::default();
    let mut recall_sum = 0.0f64;
    let mut recall_count = 0usize;
    let mut any_scraped = false;

    for raw in addrs {
        let trimmed = raw
            .trim()
            .strip_prefix("http://")
            .unwrap_or(raw.trim())
            .split('/')
            .next()
            .unwrap_or("");
        let Ok(addr) = trimmed.parse::<SocketAddr>() else {
            continue;
        };
        if !seen_addrs.insert(addr) {
            continue;
        }
        let Some(body) = fetch_metrics_http(addr) else {
            continue;
        };
        if let Some(parsed) = parse_prometheus_table_metrics(&body, &mut table_ids) {
            any_scraped = true;
            sum_opt(&mut agg.read_ops_total, parsed.read_ops_total);
            sum_opt(&mut agg.write_ops_total, parsed.write_ops_total);
            sum_opt(&mut agg.read_errors_total, parsed.read_errors_total);
            sum_opt(&mut agg.write_errors_total, parsed.write_errors_total);
            sum_opt(
                &mut agg.vector_query_errors_total,
                parsed.vector_query_errors_total,
            );
            sum_opt(&mut agg.items_total, parsed.items_total);
            sum_opt(&mut agg.total_bytes, parsed.total_bytes);
            sum_opt(&mut agg.cdc_events_pending, parsed.cdc_events_pending);
            sum_opt(
                &mut agg.partition_splits_total,
                parsed.partition_splits_total,
            );
            sum_opt(&mut agg.vector_queries_total, parsed.vector_queries_total);
            sum_opt(&mut agg.vector_segments, parsed.vector_segments);
            sum_opt(&mut agg.vector_segment_bytes, parsed.vector_segment_bytes);
            sum_opt(
                &mut agg.vector_compacted_delta_total,
                parsed.vector_compacted_delta_total,
            );
            sum_opt(
                &mut agg.vector_hot_extent_bytes,
                parsed.vector_hot_extent_bytes,
            );
            sum_opt(
                &mut agg.vector_cold_lrc_range_bytes_total,
                parsed.vector_cold_lrc_range_bytes_total,
            );
            sum_opt(
                &mut agg.vector_cold_lrc_segment_bytes,
                parsed.vector_cold_lrc_segment_bytes,
            );
            sum_opt(
                &mut agg.vector_cold_cache_hits_total,
                parsed.vector_cold_cache_hits_total,
            );
            sum_opt(
                &mut agg.vector_cold_cache_misses_total,
                parsed.vector_cold_cache_misses_total,
            );
            sum_opt(
                &mut agg.vector_spfresh_splits_total,
                parsed.vector_spfresh_splits_total,
            );
            sum_opt(
                &mut agg.vector_spfresh_merges_total,
                parsed.vector_spfresh_merges_total,
            );
            sum_opt(
                &mut agg.vector_rabitq4_fastscan_queries_total,
                parsed.vector_rabitq4_fastscan_queries_total,
            );
            max_opt(&mut agg.vector_oversample, parsed.vector_oversample);
            max_opt(&mut agg.vector_nprobe, parsed.vector_nprobe);
            if let Some(r) = parsed.vector_recall_ratio
                && r.is_finite()
                && parsed.vector_queries_total.unwrap_or(0) > 0
            {
                recall_sum += r;
                recall_count += 1;
            } else if agg.vector_recall_ratio.is_none() && parsed.vector_recall_ratio.is_some() {
                agg.vector_recall_ratio = parsed.vector_recall_ratio;
            }
        }
    }

    if recall_count > 0 {
        agg.vector_recall_ratio = Some((recall_sum / recall_count as f64).clamp(0.0, 1.0));
    }

    ScrapedMetrics {
        summary: any_scraped.then_some(agg),
        table_ids: table_ids.into_iter().collect(),
    }
}

fn fetch_metrics_http(addr: SocketAddr) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr, METRICS_SCRAPE_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(METRICS_SCRAPE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(METRICS_SCRAPE_TIMEOUT));
    let req = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        let remain = MAX_METRICS_SCRAPE_BYTES.saturating_sub(buf.len());
        if remain == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n.min(remain)]);
    }
    let raw = String::from_utf8(buf).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    Some(body.to_owned())
}

pub(crate) fn parse_prometheus_table_metrics(
    body: &str,
    table_ids: &mut BTreeSet<u64>,
) -> Option<TableClusterTelemetry> {
    let mut out = TableClusterTelemetry::default();
    let mut saw_any = false;

    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((metric_and_labels, val_str)) = line.rsplit_once(' ') else {
            continue;
        };
        if let Some(id_str) = metric_and_labels
            .strip_prefix("gamja_table_partition_items{table_id=\"")
            .and_then(|s| s.strip_suffix("\"}").or_else(|| s.split('"').next()))
            && let Ok(tid) = id_str.parse::<u64>()
            && tid > 0
        {
            table_ids.insert(tid);
        }

        if let Ok(u) = val_str.parse::<u64>() {
            match metric_and_labels {
                "gamja_table_ops_total{op=\"read\"}" => {
                    saw_any = true;
                    out.read_ops_total = Some(u);
                }
                "gamja_table_ops_total{op=\"write\"}" => {
                    saw_any = true;
                    out.write_ops_total = Some(u);
                }
                "gamja_table_op_errors_total{op=\"read\"}" => {
                    saw_any = true;
                    out.read_errors_total = Some(u);
                }
                "gamja_table_op_errors_total{op=\"write\"}" => {
                    saw_any = true;
                    out.write_errors_total = Some(u);
                }
                "gamja_table_op_errors_total{op=\"vector\"}" => {
                    saw_any = true;
                    out.vector_query_errors_total = Some(u);
                }
                "gamja_table_items" => {
                    saw_any = true;
                    out.items_total = Some(u);
                }
                "gamja_table_bytes" => {
                    saw_any = true;
                    out.total_bytes = Some(u);
                }
                "gamja_table_cdc_events_pending" => {
                    saw_any = true;
                    out.cdc_events_pending = Some(u);
                }
                "gamja_table_partition_splits_total" => {
                    saw_any = true;
                    out.partition_splits_total = Some(u);
                }
                "gamja_vector_queries_total" => {
                    saw_any = true;
                    out.vector_queries_total = Some(u);
                }
                "gamja_vector_oversample_factor" => {
                    saw_any = true;
                    out.vector_oversample = Some(u);
                }
                "gamja_vector_nprobe" => {
                    saw_any = true;
                    out.vector_nprobe = Some(u);
                }
                "gamja_vector_segments" => {
                    saw_any = true;
                    out.vector_segments = Some(u);
                }
                "gamja_vector_segment_bytes" => {
                    saw_any = true;
                    out.vector_segment_bytes = Some(u);
                }
                "gamja_vector_compacted_delta_vectors_total" => {
                    saw_any = true;
                    out.vector_compacted_delta_total = Some(u);
                }
                "gamja_vector_hot_extent_bytes" => {
                    saw_any = true;
                    out.vector_hot_extent_bytes = Some(u);
                }
                "gamja_vector_cold_lrc_range_bytes_total" => {
                    saw_any = true;
                    out.vector_cold_lrc_range_bytes_total = Some(u);
                }
                "gamja_vector_cold_lrc_segment_bytes" => {
                    saw_any = true;
                    out.vector_cold_lrc_segment_bytes = Some(u);
                }
                "gamja_vector_cold_cache_hits_total" => {
                    saw_any = true;
                    out.vector_cold_cache_hits_total = Some(u);
                }
                "gamja_vector_cold_cache_misses_total" => {
                    saw_any = true;
                    out.vector_cold_cache_misses_total = Some(u);
                }
                "gamja_vector_spfresh_splits_total" => {
                    saw_any = true;
                    out.vector_spfresh_splits_total = Some(u);
                }
                "gamja_vector_spfresh_merges_total" => {
                    saw_any = true;
                    out.vector_spfresh_merges_total = Some(u);
                }
                "gamja_vector_rabitq4_fastscan_queries_total" => {
                    saw_any = true;
                    out.vector_rabitq4_fastscan_queries_total = Some(u);
                }
                _ => {}
            }
        } else if metric_and_labels == "gamja_vector_recall_ratio"
            && let Ok(f) = val_str.parse::<f64>()
            && f.is_finite()
        {
            saw_any = true;
            out.vector_recall_ratio = Some(f.clamp(0.0, 1.0));
        }
    }

    saw_any.then_some(out)
}

fn merge_telemetry(
    scraped: Option<TableClusterTelemetry>,
    tables: &[TableOverviewView],
) -> Option<TableClusterTelemetry> {
    if scraped.is_none() && tables.is_empty() {
        return None;
    }
    let mut out = scraped.unwrap_or_default();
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
        if out.items_total.is_none() {
            out.items_total = Some(sum_items);
        }
        if out.total_bytes.is_none() {
            out.total_bytes = Some(sum_bytes);
        }
        if out.read_ops_total.is_none() {
            out.read_ops_total = Some(sum_reads);
        }
        if out.write_ops_total.is_none() {
            out.write_ops_total = Some(sum_writes);
        }
        if out.vector_queries_total.is_none() {
            out.vector_queries_total = Some(sum_vqueries);
        }
        if out.cdc_events_pending.is_none() {
            out.cdc_events_pending = Some(sum_cdc);
        }
    }

    Some(out)
}

fn sum_opt(dst: &mut Option<u64>, src: Option<u64>) {
    if let Some(v) = src {
        *dst = Some(dst.unwrap_or(0).saturating_add(v));
    }
}

fn max_opt(dst: &mut Option<u64>, src: Option<u64>) {
    if let Some(v) = src {
        *dst = Some(dst.unwrap_or(0).max(v));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prometheus_table_and_vector_metrics_cleanly() {
        let prom = "\
# HELP gamja_table_ops_total Total table operations by kind.
gamja_table_ops_total{op=\"read\"} 42
gamja_table_ops_total{op=\"write\"} 17
gamja_table_op_errors_total{op=\"read\"} 1
gamja_table_op_errors_total{op=\"write\"} 2
gamja_table_op_errors_total{op=\"vector\"} 0
gamja_table_items 120
gamja_table_bytes 65536
gamja_table_cdc_events_pending 3
gamja_table_partition_splits_total 1
gamja_table_partition_items{table_id=\"9\"} 120
gamja_vector_queries_total 15
gamja_vector_recall_ratio 0.945000
gamja_vector_oversample_factor 4
gamja_vector_nprobe 8
gamja_vector_segments 2
gamja_vector_segment_bytes 16384
gamja_vector_compacted_delta_vectors_total 100
gamja_vector_hot_extent_bytes 12288
gamja_vector_cold_lrc_range_bytes_total 2048
gamja_vector_cold_lrc_segment_bytes 65536
gamja_vector_cold_cache_hits_total 9
gamja_vector_cold_cache_misses_total 2
gamja_vector_spfresh_splits_total 4
gamja_vector_spfresh_merges_total 1
gamja_vector_rabitq4_fastscan_queries_total 13
";
        let mut ids = BTreeSet::new();
        let parsed = parse_prometheus_table_metrics(prom, &mut ids).unwrap();
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), vec![9]);
        assert_eq!(parsed.read_ops_total, Some(42));
        assert_eq!(parsed.write_ops_total, Some(17));
        assert_eq!(parsed.cdc_events_pending, Some(3));
        assert_eq!(parsed.vector_segments, Some(2));
        assert_eq!(parsed.vector_segment_bytes, Some(16384));
        assert_eq!(parsed.vector_compacted_delta_total, Some(100));
        assert_eq!(parsed.vector_hot_extent_bytes, Some(12288));
        assert_eq!(parsed.vector_cold_lrc_range_bytes_total, Some(2048));
        assert_eq!(parsed.vector_cold_lrc_segment_bytes, Some(65536));
        assert_eq!(parsed.vector_cold_cache_hits_total, Some(9));
        assert_eq!(parsed.vector_cold_cache_misses_total, Some(2));
        assert_eq!(parsed.vector_spfresh_splits_total, Some(4));
        assert_eq!(parsed.vector_spfresh_merges_total, Some(1));
        assert_eq!(parsed.vector_rabitq4_fastscan_queries_total, Some(13));
        assert_eq!(parsed.vector_nprobe, Some(8));
        assert_eq!(parsed.vector_oversample, Some(4));
        assert!((parsed.vector_recall_ratio.unwrap() - 0.945).abs() < 1e-6);

        let partial =
            parse_prometheus_table_metrics("gamja_vector_queries_total 1\n", &mut BTreeSet::new())
                .unwrap();
        assert_eq!(partial.vector_queries_total, Some(1));
        assert_eq!(partial.vector_hot_extent_bytes, None);
        assert_eq!(partial.vector_cold_lrc_range_bytes_total, None);
        assert_eq!(partial.vector_spfresh_splits_total, None);
        assert_eq!(partial.vector_rabitq4_fastscan_queries_total, None);
    }
}
