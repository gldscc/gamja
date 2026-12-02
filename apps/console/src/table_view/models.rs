//! View models and builders for Table & Vector observability.

use crate::encode_hex;
use contracts::table::{
    KeyAttribute, MultiVectorIndexSpec, PartitionDirectorySnapshot, PayloadIndexSpec, Projection,
    SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableMetricsSnapshot, TableSchema,
    TableTelemetrySummary, VectorIndexSpec,
};
use serde::{Deserialize, Serialize};

const MAX_PARTITIONS_PER_VIEW: usize = 64;

/// Cluster-wide Table & Vector telemetry summary served by `/console/api/cluster/snapshot`.
pub type TableClusterTelemetry = TableTelemetrySummary;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSecondaryIndexView {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_key: Option<KeyAttribute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<KeyAttribute>,
    pub projection: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSparseIndexView {
    pub name: String,
    pub attribute: String,
    pub metric: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k1_millis: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b_millis: Option<u16>,
    pub tokenizer: String,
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
    pub partition_key: KeyAttribute,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<KeyAttribute>,
    pub lsi_count: usize,
    pub gsi_count: usize,
    #[serde(default)]
    pub secondary_indexes: Vec<TableSecondaryIndexView>,
    #[serde(default)]
    pub vector_indexes: Vec<VectorIndexSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<TableSparseIndexView>,
    #[serde(default)]
    pub payload_indexes: Vec<PayloadIndexSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<MultiVectorIndexSpec>,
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

pub(crate) fn build_table_view(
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
            sort_key: Some(lsi.sort_key.clone()),
            projection: format_projection(&lsi.projection),
        });
    }
    for gsi in &schema.gsis {
        secondary_indexes.push(TableSecondaryIndexView {
            name: gsi.name.clone(),
            kind: "GSI".to_owned(),
            partition_key: Some(gsi.key_schema.partition_key.clone()),
            sort_key: gsi.key_schema.sort_key.clone(),
            projection: format_projection(&gsi.projection),
        });
    }

    let sparse_indexes = schema
        .sparse_indexes
        .iter()
        .map(build_sparse_index_view)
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
        partition_key: schema.key_schema.partition_key,
        sort_key: schema.key_schema.sort_key,
        lsi_count: schema.lsis.len(),
        gsi_count: schema.gsis.len(),
        secondary_indexes,
        vector_indexes: schema.vector_indexes,
        sparse_indexes,
        payload_indexes: schema.payload_indexes,
        multi_vector_indexes: schema.multi_vector_indexes,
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

fn build_sparse_index_view(s: &SparseIndexSpec) -> TableSparseIndexView {
    let (metric, k1_millis, b_millis) = match s.metric {
        SparseMetric::Bm25 {
            k1_millis,
            b_millis,
        } => ("BM25".to_owned(), Some(k1_millis), Some(b_millis)),
        SparseMetric::DotProduct => ("DotProduct".to_owned(), None, None),
    };
    let tokenizer = match s.tokenizer {
        SparseTokenizerMode::UnicodeWordCjk2Gram => "UnicodeWordCjk2Gram",
        SparseTokenizerMode::PreTokenizedSparse => "PreTokenizedSparse",
    };
    TableSparseIndexView {
        name: s.name.clone(),
        attribute: s.attribute.clone(),
        metric,
        k1_millis,
        b_millis,
        tokenizer: tokenizer.to_owned(),
    }
}
