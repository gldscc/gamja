# Gamja Observability Guide (Standalone Default & Optional Prometheus / Grafana)

## 1. Built-in Standalone Telemetry (Default)

All 10 long-running Gamja MSA daemons (`gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-s3`, `gamja-gw-nfs`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-gw-table`, `gamja-csi`, and optional `gamja-autopilot`) expose a zero-dependency HTTP/1.1 observability server on port `:9090` (`crates/transport/src/metrics/` and `apps/autopilot/src/server.rs`).

- **Lock-free & bounded**: `/metrics` and `/readyz` read atomic/lock-free `MetricsSnapshot` state and never acquire the storage writer mutex. Responses are capped at 256 KiB (`MAX_METRICS_REPLY_BYTES`), bounded to 16 concurrent connections, and subject to a 2-second timeout.
- **Health probes**:
  - `GET /livez` -> `200 OK` (`alive`) while the process runtime is responsive.
  - `GET /readyz` -> `200 OK` (`ready`) when active and un-fenced, or `503 Service Unavailable` (`not ready`) during drain/maintenance/fencing or controller quorum loss.
- **Standalone Console**: `gamja-console` (`:8080`) natively polls controller snapshots, `:7000` agent telemetry, and agent `:9090/metrics` directly, so small and single-site deployments have full operational visibility without deploying Prometheus or Grafana.

> **Security boundary**: `:9090` is strictly an internal **Zone 2 (`gamja-internal`)** endpoint. Never expose `:9090` through public Ingress or host port mappings.

---

## 2. Optional External Prometheus Scraping

An external Prometheus instance running inside the `gamja-internal` Docker network or Kubernetes cluster namespace can scrape `:9090/metrics` across all components.

### Docker Compose (`gamja-internal`) example

```yaml
scrape_configs:
  - job_name: gamja-msa
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets:
          - gamja-controller:9090
          - gamja-agent:9090
          - gamja-console:9090
          - gamja-autopilot:9090 # optional, when compose.autopilot.yaml or autopilot.enabled=true
          - gamja-gw-s3:9090
          - gamja-gw-nfs:9090
          - gamja-gw-registry:9090
          - gamja-gw-webdav:9090
          - gamja-gw-table:9090
```

### Kubernetes `PrometheusRule` & Alerting

Apply [`prometheus-alerts.yaml`](prometheus-alerts.yaml) to a cluster with Prometheus Operator installed:

```sh
kubectl apply -n gamja -f deploy/observability/prometheus-alerts.yaml
```

If using standalone Prometheus without the `PrometheusRule` CRD, copy the `spec.groups` block from `prometheus-alerts.yaml` into a file referenced by `rule_files` in `prometheus.yml`.

Covered alert rules:
- `GamjaQuorumLossRisk` / `GamjaSubQuorumFailClosed` (replication peer loss, controller quorum loss, authority fencing, EC safety brake / unrecoverable stripes)
- `GamjaDiskHighUsage` (`> 80%` warning, `> 90%` critical on `gamja_disk_bytes`)
- `GamjaOnlineGcStalled` (aged pinned read snapshot `gamja_gc_oldest_pinned_snapshot_age_seconds` or pending free segments with zero GC sweeps)
- `GamjaVectorColdCacheMissSpike` & `GamjaSpfreshSplitRateHigh` (S3-FIFO miss ratio spike during vector queries; partition split & vector delta compaction rate)
- `GamjaControllerFailoverTriggered` & `GamjaWriteRejectionRate` (replication term / controller readiness transitions; storage/table write error ratio & memory denials)

---

## 3. Optional Grafana Cluster Overview Dashboard

Import [`grafana-cluster-overview.json`](grafana-cluster-overview.json) in Grafana:
1. Open **Dashboards -> New -> Import -> Upload dashboard JSON file**.
2. Select your Prometheus datasource (`DS_PROMETHEUS`) when prompted.
3. Filter by `$instance` to inspect individual agents/controllers or view cluster-wide aggregates.

---

## 4. Exported `:9090/metrics` Reference & Phase 10 Notes

All queries in `prometheus-alerts.yaml` and `grafana-cluster-overview.json` use exact metric names rendered by `crates/transport/src/metrics/`:

| Subsystem | Source File | Key Series |
| --- | --- | --- |
| Node / Probe | `prometheus.rs` | `gamja_node_ready`, `gamja_node_state` |
| Agent / Store I/O | `prometheus.rs` | `gamja_agent_info`, `gamja_agent_uptime_seconds`, `gamja_store_generation`, `gamja_store_read_views`, `gamja_store_write_waiters`, `gamja_store_ops_total`, `gamja_store_bytes_total`, `gamja_store_op_latency_seconds_bucket` |
| Disk & Online GC | `prometheus.rs` | `gamja_disk_bytes`, `gamja_gc_oldest_pinned_snapshot_age_seconds`, `gamja_gc_pending_free_segments`, `gamja_gc_runs_total`, `gamja_gc_reclaimed_bytes_total`, `gamja_gc_adaptive_threshold_percent` |
| Memory & S3-FIFO | `prometheus.rs` | `gamja_memory_bytes`, `gamja_cache_s3fifo_entries`, `gamja_cache_s3fifo_events_total`, `gamja_memory_elastic_reclaims_total`, `gamja_memory_elastic_reclaimed_bytes_total`, `gamja_memory_denials_total` |
| Replication & EC | `prometheus_repl.rs` | `gamja_repl_term`, `gamja_repl_committed_order`, `gamja_repl_applied_order`, `gamja_repl_fenced`, `gamja_repl_peer_reachable`, `gamja_repl_peer_durable_order`, `gamja_ec_local_shards`, `gamja_ec_local_shard_bytes`, `gamja_ec_stripe_manifests`, `gamja_ec_reconcile_stripes`, `gamja_ec_reconcile_bytes_repaired_total`, `gamja_ec_reconcile_brake_active`, `gamja_ec_auto_sealed_segments_total`, `gamja_ec_auto_sealed_bytes_total`, `gamja_ec_orphan_pending_deletes`, `gamja_ec_orphan_deleted_total`, `gamja_ec_orphan_reclaimed_bytes_total` |
| Multiplex `:7000` RPC | `prometheus.rs` | `gamja_rpc_requests_total`, `gamja_rpc_inflight` |
| Table & Vector | `prometheus_table.rs` | `gamja_table_ops_total`, `gamja_table_op_errors_total`, `gamja_table_op_latency_seconds_bucket`, `gamja_table_items`, `gamja_table_bytes`, `gamja_table_cdc_events_pending`, `gamja_table_partition_splits_total`, `gamja_table_partition_items`, `gamja_vector_queries_total`, `gamja_vector_recall_ratio`, `gamja_vector_oversample_factor`, `gamja_vector_nprobe`, `gamja_vector_segments`, `gamja_vector_segment_bytes`, `gamja_vector_compacted_delta_vectors_total` |
| Autopilot (optional) | `apps/autopilot/src/service.rs` | `gamja_node_ready`, `gamja_autopilot_llm_enabled`, `gamja_autopilot_tickets_total`, `gamja_autopilot_incidents_coalesced_total`, `gamja_autopilot_approvals_pending`, `gamja_autopilot_ask_total`, `gamja_autopilot_subscriber_events_total`, `gamja_autopilot_audit_chain_valid` |

**Phase 10 & Internal Counters Note**:
- Panels marked `[Phase 10 Planned]` in `grafana-cluster-overview.json` (SPFresh LIRE posting-list split/merge details, RaBitQ4 FastScan32 counters, and LRC local-XOR vs global-parity repair breakdown) currently query active baseline metrics (`gamja_table_partition_splits_total`, `gamja_vector_compacted_delta_vectors_total`, `gamja_ec_reconcile_bytes_repaired_total`) until dedicated Phase 10 telemetry fields are wired into `prometheus_table.rs` / `prometheus_repl.rs`.
- Similarly, internal GC `expired_pins_total` (`crates/pool/src/gc/online/engine.rs`) is tracked inside the online GC engine and not yet exported to `:9090/metrics`; `GamjaOnlineGcStalled` therefore alerts on `gamja_gc_oldest_pinned_snapshot_age_seconds` and stalled `gamja_gc_runs_total` with `gamja_gc_pending_free_segments`.
