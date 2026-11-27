//! View models and builders for Table & Vector observability.

use crate::encode_hex;
use contracts::table::{
    DistanceMetric, PartitionDirectorySnapshot, Projection, QuantizationKind, TableMetricsSnapshot,
    TableSchema,
};
use serde::{Deserialize, Serialize};

const MAX_PARTITIONS_PER_VIEW: usize = 64;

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

pub(super) fn build_table_view(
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
