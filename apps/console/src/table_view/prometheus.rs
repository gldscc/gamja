//! Bounded `:9090/metrics` Prometheus scraping and table/vector metric parsing.

use super::models::TableClusterTelemetry;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

const MAX_METRICS_SCRAPE_BYTES: usize = 256 * 1024;
const METRICS_SCRAPE_TIMEOUT: Duration = Duration::from_millis(400);

pub(super) struct ScrapedMetrics {
    pub summary: Option<TableClusterTelemetry>,
    pub table_ids: Vec<u64>,
}

pub(super) fn scrape_agent_table_metrics(addrs: &[String]) -> ScrapedMetrics {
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

pub fn parse_prometheus_table_metrics(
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
