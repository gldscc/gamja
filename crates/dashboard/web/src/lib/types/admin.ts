import type {
  CandidateState,
  DeviceInfo,
  MaintenanceKind,
  NodeState,
  StorageSpaceUsage,
  StorageUsageSummary,
} from './common';
import type { TableClusterTelemetry, TableOverviewView } from './tables';

export interface RuntimeInfo {
  started_at_ms: number;
  name: string;
  version: string;
  uptime_seconds: number;
  state: string;
  transactions: number;
  read_views: number;
  write_waiters: number;
}

export interface VolumeInfo {
  id: string;
  generation: number;
  capacity_bytes: number;
  committed_bytes: number;
  append_only: boolean;
  buffered_io: boolean;
}

export interface MemoryInfo {
  accounted_bytes: number;
  cache_bytes: number;
  budget_bytes: number;
  rss_bytes: number | null;
  idle_target_bytes: number;
}

export interface PerformanceInfo {
  read_iops: number | null;
  write_iops: number | null;
  read_bytes_per_second: number | null;
  write_bytes_per_second: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  errors_per_second: number | null;
  compression_ratio: number | null;
  dedup_ratio: number | null;
}

export interface ServiceInfo {
  name: string;
  state: string;
  endpoint: string | null;
  detail: string;
}

export interface JobInfo {
  id: number;
  updated_at_ms: number;
  name: string;
  state: string;
  progress: number | null;
  detail: string;
}

export interface NoticeInfo {
  level: string;
  title: string;
  detail: string;
}

export interface TelemetrySample {
  at_ms: number;
  read_iops: number | null;
  write_iops: number | null;
  p99_ms: number | null;
  rss_bytes: number | null;
  accounted_bytes: number;
}

export interface CapacityAnalysis {
  allocated_extent_bytes: number;
  reusable_extent_bytes: number;
  unallocated_extent_bytes: number;
  reserved_bytes: number;
  captured_at_ms: number;
  generation: number;
  unique_logical_bytes: number;
  stored_payload_bytes: number;
  manifest_references: number;
  unique_chunks: number;
  referenced_logical_bytes: number;
  metadata_record_bytes: number;
}

export interface Snapshot {
  source: string;
  captured_at_ms: number;
  runtime: RuntimeInfo;
  volume: VolumeInfo;
  memory: MemoryInfo;
  performance: PerformanceInfo;
  devices: DeviceInfo[];
  services: ServiceInfo[];
  jobs: JobInfo[];
  notices: NoticeInfo[];
  history: TelemetrySample[];
  history_hour: TelemetrySample[];
  history_six_hours: TelemetrySample[];
  analysis: CapacityAnalysis | null;
  management: string[];
  candidates: string[];
  candidate_states?: CandidateState[];
  unapproved_devices?: string[];
  storage_usage: StorageSpaceUsage[];
  storage_usage_summary: StorageUsageSummary | null;
}

export interface ControllerPeerStatus {
  node_id: string;
  addr: string;
  is_leader: boolean;
  reachable: boolean;
  durable_order: number;
}

export interface JoinTokenSummary {
  token_id: string;
  role: string;
  node_hint: string | null;
  ttl_secs: number;
  max_uses: number;
  used_count: number;
  revoked: boolean;
  expires_at_ms?: number;
}

export interface ReplicaMemberView {
  replica_id: string;
  node_id: string;
  role: string;
  node_state: NodeState;
  reachable: boolean;
  term: number;
  committed_order: number;
  applied_order: number;
  lag: number;
}

export interface ReplicaGroupView {
  group_id: string;
  leader_replica: string;
  leader_node_id: string | null;
  term: number;
  quorum_size: number;
  members: ReplicaMemberView[];
  erasure: string | null;
  last_promotion_ms: number;
  sub_quorum_fail_closed: boolean;
}

export interface DiskGcStats {
  capacity_bytes: number;
  committed_bytes: number;
  reusable_bytes: number;
  unallocated_bytes: number;
  append_only: boolean;
  oldest_pinned_snapshot_age_secs: number;
  pending_free_segments: number;
  gc_runs_total: number;
  gc_reclaimed_bytes_total: number;
  gc_adaptive_threshold_percent: number;
}

export interface ElasticMemoryStats {
  budget_bytes: number;
  used_bytes: number;
  peak_bytes: number;
  cache_bytes: number;
  rss_bytes: number | null;
  s3_fifo_small_entries: number;
  s3_fifo_main_entries: number;
  s3_fifo_ghost_entries: number;
  s3_fifo_hits_total: number;
  s3_fifo_misses_total: number;
  s3_fifo_promotions_total: number;
  elastic_reclaims_total: number;
  elastic_reclaimed_bytes_total: number;
  memory_denials_total: number;
}

export interface MemoryLeaseInfo {
  lease_id?: string;
  owner?: string;
  granted_bytes: number;
  budget_bytes: number;
  pressure_pct?: number;
  reclaim_count?: number;
  denials?: number;
}

export interface AutoSealStats {
  sealed_segments_total: number;
  sealed_bytes_total: number;
  skipped_insufficient_domains_total: number;
}

export interface OrphanGcStats {
  pending_deletes: number;
  deleted_remote_shards_total: number;
  deleted_local_orphans_total: number;
  reclaimed_shard_bytes_total: number;
}

export type SelfHealerBrake =
  | string
  | {
      reason: string;
      unhealthy_nodes?: number;
      total_nodes?: number;
      limit_bps?: number;
    };

export interface ReconcileReport {
  stripes_healthy: number;
  stripes_degraded: number;
  stripes_repaired: number;
  brake_triggered: SelfHealerBrake | null;
}

export interface ReplicationStatus {
  role: string;
  group?: string;
  term: number;
  fenced: boolean;
  committed_order: number;
  applied_order: number;
  local_shards: number;
  local_shard_bytes: number;
  stripe_manifests: number;
  auto_seal?: AutoSealStats;
  orphan_gc?: OrphanGcStats;
  last_reconcile?: ReconcileReport | null;
}

export interface AgentCardView {
  replica_id: string;
  group_id: string | null;
  node_id: string;
  pool_id: string;
  rack: string;
  rpc_addr: string;
  metrics_addr: string | null;
  role: string;
  node_state: NodeState;
  generation: number;
  uptime_secs: number;
  version: string;
  last_heartbeat_ms: number;
  snapshot_pin_ttl_secs: number;
  disk: DiskGcStats;
  memory: ElasticMemoryStats;
  memory_lease?: MemoryLeaseInfo | null;
  in_flight_maintenance?: MaintenanceKind[];
  p50_ms?: number | null;
  p95_ms?: number | null;
  p99_ms?: number | null;
  replication: ReplicationStatus | null;
  devices: DeviceInfo[];
}

export interface ReadWritePoint {
  ts_ms: number;
  read_bps: number;
  write_bps: number;
  read_iops: number;
  write_iops: number;
}

export interface ReadWriteSeries {
  '15m': ReadWritePoint[];
  '1h': ReadWritePoint[];
  '6h': ReadWritePoint[];
}

export interface QosPipeStats {
  p0: number;
  p1: number;
  p2: number;
  credit_stalls: number;
  quic_pct: number;
}

export interface MicroStoreCell {
  id: string;
  latency_ms: number;
  pressure_pct: number;
  in_flight_maintenance: string[];
  memory_lease_bytes: number;
}

export interface CapacityWaterfall {
  logical: number;
  fastcdc: number;
  zstd: number;
  physical: number;
}

export interface ElasticMemorySummary {
  used: number;
  budget: number;
}

export interface WorkloadMix {
  s3: number;
  table: number;
  csi: number;
  oci_nfs: number;
}

export interface OverviewTelemetryBands {
  read_write_series: ReadWriteSeries;
  latency_histogram: number[];
  p50_ms: number;
  p99_ms: number;
  qos_pipe: QosPipeStats;
  micro_stores: MicroStoreCell[];
  capacity_waterfall: CapacityWaterfall;
  elastic_memory: ElasticMemorySummary;
  delta_overlay_pressure_pct: number;
  scrub_pct: number;
  workload_mix: WorkloadMix;
}

export interface ClusterSnapshot extends Partial<OverviewTelemetryBands> {
  mode: string;
  cluster_id: string;
  revision: number;
  term: number;
  committed_order: number;
  applied_order: number;
  leader_addr: string;
  quorum_size: number;
  ca_sha256_pin: string;
  active_join_tokens: number;
  issued_certs_count: number;
  audit_head_seq: number;
  audit_head_hash: string;
  captured_at_ms: number;
  controllers: ControllerPeerStatus[];
  replica_groups: ReplicaGroupView[];
  join_tokens: JoinTokenSummary[];
  agents: AgentCardView[];
  tables: TableOverviewView[];
  table_telemetry?: TableClusterTelemetry | null;
}

export type RollupWindow = '1m' | '5m' | '1h';

export interface MetricSample {
  name: string;
  timestamp_ms: number;
  value: number;
  p50?: number | null;
  p95?: number | null;
  p99?: number | null;
  labels: Record<string, string>;
}

export interface NodeTelemetrySnapshot {
  node_id: string;
  captured_at_ms: number;
  window: RollupWindow;
  cpu_usage_pct: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  iops_read: number;
  iops_write: number;
  throughput_read_bps: number;
  throughput_write_bps: number;
  p99_latency_us: number;
  samples: MetricSample[];
}

export interface ClusterTelemetrySummary extends Partial<OverviewTelemetryBands> {
  captured_at_ms: number;
  window: RollupWindow;
  total_nodes: number;
  healthy_nodes: number;
  degraded_nodes: number;
  total_capacity_bytes: number;
  used_capacity_bytes: number;
  total_iops: number;
  total_bandwidth_bps: number;
  p99_latency_us: number;
  nodes: NodeTelemetrySnapshot[];
}

export interface ErasureResolution {
  tier1_replicas: number;
  tier2_scheme: string | null;
  single_node_disk_ec: boolean;
  upgrade_blocked_reason: string | null;
  next_upgrade_hint: string | null;
}

export interface ErasureStatus {
  policy: 'auto' | { manual: unknown };
  healthy_nodes: number;
  parity_layout: string;
  node_tolerance: number;
  resolution: ErasureResolution;
}

export interface DoctorCheckItem {
  id: string;
  category: string;
  status: 'pass' | 'warn' | 'fail';
  summary: string;
  remediation?: string | null;
}

export interface DoctorReport {
  generated_at_ms: number;
  overall: 'pass' | 'warn' | 'fail';
  passed: number;
  warned: number;
  failed: number;
  checks: DoctorCheckItem[];
}

export interface PreflightReport {
  generated_at_ms: number;
  ready: boolean;
  checks: DoctorCheckItem[];
}

export interface CloudEvent {
  id?: string;
  source?: string;
  type?: string;
  event_type?: string;
  subject?: string;
  severity?: 'info' | 'warning' | 'critical' | string;
  time_ms?: number;
  data?: { summary?: string; [key: string]: unknown };
}

export interface OutboxEventRecord {
  seq: number;
  created_at_ms?: number;
  event?: CloudEvent;
  type?: string;
  event_type?: string;
  subject?: string;
  severity?: string;
  time_ms?: number;
  source?: string;
  data?: { summary?: string; [key: string]: unknown };
}

export type HookPreset = 'webhook' | 'slack' | 'discord' | 'teams' | 'pager_duty' | 'opsgenie';
export type HookSeverity = 'info' | 'warning' | 'critical';

export interface HookFilter {
  event_types: string[];
  min_severity: HookSeverity;
  subjects: string[];
}

export interface HookConfig {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  enabled: boolean;
  dedup_window_secs: number;
  secret_masked?: string | null;
  filter: HookFilter;
}

export interface HookUpsertRequest {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  enabled: boolean;
  dedup_window_secs: number;
  secret?: string;
  filter: HookFilter;
}

export interface HookDlqEntry {
  entry_id: string;
  hook_id: string;
  attempts: number;
  last_error?: string | null;
  event?: CloudEvent;
}

export type ConsoleAdminOp =
  | {
      action: 'join_token_issue';
      role: string;
      node_hint?: string | null;
      ttl_secs?: number;
      max_uses?: number;
    }
  | { action: 'join_token_revoke'; token_id: string }
  | { action: 'node_cordon'; target_node_id: string; reason?: string }
  | { action: 'node_uncordon'; target_node_id: string; reason?: string }
  | { action: 'node_drain'; target_node_id: string; reason?: string }
  | { action: 'node_maintenance'; target_node_id: string; reason?: string }
  | { action: 'repl_reconcile'; target_node_id: string }
  | {
      action: 'repl_step_down';
      target_node_id: string;
      group: string;
      expected_term: number;
      drain_timeout_ms?: number;
    }
  | {
      action: 'repl_promote';
      target_node_id: string;
      group: string;
      new_term: number;
      min_required_order: number;
      peers?: unknown[];
    }
  | { action: 'gc_trigger'; target_node_id: string; mark_timeout_ms?: number; dry_run?: boolean }
  | { action: 'seal_segment'; target_node_id: string; segment?: string | null; dry_run?: boolean }
  | { action: 'device_op'; target_node_id: string; request: Record<string, unknown> }
  | {
      action: 'table_split_partition';
      table: string;
      partition_id: number;
      split_key_hex?: string;
      expected_epoch?: number;
    }
  | {
      action: 'table_compact_vectors';
      table: string;
      index_name: string;
      partition_id?: number;
    }
  | { action: 'scrub_iops_set'; target_node_id: string; iops_limit: number }
  | { action: 'rebalance_throttle_set'; target: string; mbps: number }
  | { action: 'rack_drain'; rack_id: string; reason?: string };

export interface AdminOpPreviewReply {
  action: string;
  target: string;
  expected_confirmation: string;
  impact: string;
  confirmation_token: string;
  confirmation_digest: string;
  expires_at: number;
  ttl_seconds: number;
}

export interface AdminOpExecuteReply {
  ok: boolean;
  audit_seq: number;
  detail: string;
}

export interface ManagementCommand {
  operation: 'analyze' | 'join' | 'grow' | 'replace' | 'remove' | 'restart' | 'drain' | 'handoff';
  device?: number;
  candidate?: number;
  capacity?: number | null;
}

export interface PlacementChange {
  id: { protocol: string; resource: string; shard: number };
  source?: { pool: string } | null;
  target_node: string;
  target: { pool: string };
  bytes?: number;
}

export interface PlacementPreviewResponse {
  changes: PlacementChange[];
}
