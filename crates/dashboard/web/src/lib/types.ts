export type Locale = 'en' | 'ko';

export type NodeState =
  | 'active'
  | 'degraded'
  | 'cordoned'
  | 'draining'
  | 'maintenance'
  | 'fenced';

export type MaintenanceKind =
  | 'auto_sealer'
  | 'rebalance'
  | 'scrub'
  | 'online_gc'
  | 'vector_compact';

export interface ViewerTarget {
  id?: string;
  name: string;
  access: 'full' | 'read_write' | 'read_only' | string;
  read_only: boolean;
  allow_patterns: string[];
  deny_patterns: string[];
}

export interface ViewerSpace {
  accessible: boolean;
  count: number;
  targets: ViewerTarget[];
  configured?: boolean;
  can_pull?: boolean;
  can_push?: boolean;
}

export interface ViewerRule {
  resource: string;
  action: string;
  object: string;
  effect: string;
  source?: string;
}

export interface ViewerRange {
  display_name?: string;
  email?: string;
  provider?: string;
  access_level?: 'full_admin' | 'scoped_admin' | 'scoped_editor' | 'read_only' | 'restricted' | string;
  roles?: string[];
  groups?: string[];
  scim_managed?: boolean;
  scim_active?: boolean;
  spaces?: {
    buckets?: ViewerSpace;
    files?: ViewerSpace;
    registry?: ViewerSpace;
  };
  rules?: ViewerRule[];
}

export interface Session {
  csrf_token: string;
  expires_at: number;
  is_admin: boolean;
  principal: string;
  provider: string | null;
  role: string | null;
  permissions_revision: string | number;
  viewer_range: ViewerRange | null;
}

export interface AuthStatus {
  rbac_configured: boolean;
  rbac_scopes: string[];
  rbac_revision: string | null;
  oidc_configured: boolean;
  oidc_issuer: string | null;
  saml_configured: boolean;
  saml_label: string | null;
  saml_entity_id: string | null;
  scim_configured: boolean;
  local_admin_initialized: boolean;
  local_admin_disabled: boolean;
}

export type OidcPreset = 'okta' | 'google' | 'entra' | 'keycloak' | 'custom';

export interface OidcExternalAuthConfig {
  enabled: boolean;
  preset: OidcPreset;
  issuer_url: string;
  client_id: string;
  client_secret_masked: string | null;
  admin_claim: string;
  admin_value: string;
}

export interface SamlExternalAuthConfig {
  enabled: boolean;
  idp_metadata_url: string | null;
  idp_metadata_xml: string | null;
  sp_entity_id: string | null;
  acs_url: string | null;
}

export interface ScimExternalAuthConfig {
  enabled: boolean;
  token_masked: string | null;
  scim_endpoint: string | null;
}

export interface ExternalAuthConfig {
  oidc: OidcExternalAuthConfig;
  saml: SamlExternalAuthConfig;
  scim: ScimExternalAuthConfig;
  updated_at_ms: number;
}

export interface ExternalAuthUpsertReq {
  oidc: {
    enabled: boolean;
    preset: OidcPreset;
    issuer_url: string;
    client_id: string;
    client_secret?: string | null;
    admin_claim: string;
    admin_value: string;
  };
  saml: {
    enabled: boolean;
    idp_metadata_url?: string | null;
    idp_metadata_xml?: string | null;
    sp_entity_id?: string | null;
  };
  scim: {
    enabled: boolean;
  };
}

export interface OidcDiscoveryTestResp {
  ok: boolean;
  issuer?: string | null;
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  jwks_uri?: string | null;
  error?: string | null;
}

export interface ScimRotateTokenResp {
  token: string;
  token_masked: string;
}

export interface RbacSettings {
  scopes: string[];
  default_role: string | null;
  policy_csv: string;
}

export interface RbacPolicy {
  configured: boolean;
  revision?: string;
  settings?: RbacSettings;
}

export interface ScimUser {
  id: string;
  user_name: string;
  display_name?: string;
  email?: string;
  active: boolean;
  groups: string[];
}

export interface ScimGroup {
  id: string;
  display_name: string;
  members: string[];
}

export interface ScimToken {
  id: string;
  name: string;
  prefix: string;
  revoked: boolean;
  created_at?: number;
}

export interface IssuedScimToken {
  id: string;
  name: string;
  token: string;
  prefix: string;
}

export interface ScimDirectory {
  scim_enabled: boolean;
  users: ScimUser[];
  groups: ScimGroup[];
  tokens: ScimToken[];
}

export type CandidateState =
  | 'new_image_path'
  | 'active_member'
  | 'matching_member'
  | 'inactive_member'
  | 'foreign_pool'
  | 'pending_transfer'
  | 'retired'
  | 'nonblank'
  | 'unverified_device'
  | 'unverified_image'
  | 'unavailable';

export type StorageSpaceKind = 'bucket' | 'share' | 'registry';

export interface StorageSpaceUsage {
  kind: StorageSpaceKind;
  id: string;
  name: string;
  dataset: number | null;
  logical_bytes: number | null;
  stored_bytes: number | null;
  item_count: number | null;
  truncated: boolean;
  read_only: boolean;
  owner: string | null;
  updated_at_ms: number | null;
}

export interface StorageUsageSummary {
  total_logical_bytes: number | null;
  total_stored_bytes: number | null;
  total_items: number | null;
  bucket_logical_bytes: number | null;
  share_logical_bytes: number | null;
  registry_logical_bytes: number | null;
  bucket_count: number;
  share_count: number;
  registry_count: number;
  truncated: boolean;
  captured_at_ms: number;
}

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

export interface DeviceInfo {
  path?: string | null;
  error?: string | null;
  id: number;
  uuid: string;
  kind: string;
  state: string;
  capacity_bytes: number;
  observed_capacity_bytes: number;
  committed_bytes: number;
  pending_bytes: number;
  logical_sector_bytes: number;
  physical_sector_bytes: number;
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

export interface TableKeyAttrView {
  name: string;
  kind: string;
}

export interface TableSecondaryIndexView {
  name: string;
  kind: string;
  partition_key?: TableKeyAttrView | null;
  sort_key?: TableKeyAttrView | null;
  projection: string;
}

export interface TableVectorIndexView {
  name: string;
  vector_attr: string;
  dimension: number;
  metric: string;
  quantization: string;
  nlist: number;
}

export interface TableSparseIndexView {
  name: string;
  attribute: string;
  metric: string;
  k1_millis?: number | null;
  b_millis?: number | null;
  tokenizer: string;
}

export interface TablePayloadIndexView {
  name: string;
  attribute: string;
  field_type: string;
}

export interface TableMultiVectorIndexView {
  name: string;
  attribute: string;
  dimensions: number;
  metric: string;
  compression: string;
}

export interface TablePartitionView {
  partition_id: number;
  group_id: string;
  epoch: number;
  start_key_hex: string;
  end_key_hex?: string | null;
}

export interface TableMetricsView {
  item_count: number | null;
  total_bytes: number | null;
  read_ops_total: number | null;
  write_ops_total: number | null;
  vector_queries_total: number | null;
  cdc_events_pending: number | null;
  captured_at_ms: number | null;
}

export interface TableOverviewView {
  table_id: number;
  name: string;
  partition_key: TableKeyAttrView;
  sort_key?: TableKeyAttrView | null;
  lsi_count: number;
  gsi_count: number;
  secondary_indexes: TableSecondaryIndexView[];
  vector_indexes: TableVectorIndexView[];
  sparse_indexes: TableSparseIndexView[];
  payload_indexes: TablePayloadIndexView[];
  multi_vector_indexes: TableMultiVectorIndexView[];
  ttl_attr?: string | null;
  ttl_enabled: boolean;
  read_capacity_units: number;
  write_capacity_units: number;
  directory_epoch: number;
  partition_count: number;
  partitions: TablePartitionView[];
  metrics: TableMetricsView;
  created_at_ms: number;
}

export interface TableClusterTelemetry {
  read_ops_total: number | null;
  write_ops_total: number | null;
  read_errors_total: number | null;
  write_errors_total: number | null;
  vector_query_errors_total: number | null;
  items_total: number | null;
  total_bytes: number | null;
  cdc_events_pending: number | null;
  partition_splits_total: number | null;
  vector_queries_total: number | null;
  vector_recall_ratio: number | null;
  vector_oversample: number | null;
  vector_nprobe: number | null;
  vector_segments: number | null;
  vector_segment_bytes: number | null;
  vector_compacted_delta_total: number | null;
  vector_hot_extent_bytes: number | null;
  vector_cold_lrc_range_bytes_total: number | null;
  vector_cold_lrc_segment_bytes: number | null;
  vector_cold_cache_hits_total: number | null;
  vector_cold_cache_misses_total: number | null;
  vector_spfresh_splits_total: number | null;
  vector_spfresh_merges_total: number | null;
  vector_rabitq4_fastscan_queries_total: number | null;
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

export type PayloadFilter =
  | { Eq: { attribute: string; value: string | number } }
  | { BoolEq: { attribute: string; value: boolean } }
  | { Range: { attribute: string; min: number | null; max: number | null } }
  | { TagContainsAny: { attribute: string; tags: string[] } };

export type FusionStrategy =
  | { Rrf: { k: number } }
  | { WeightedLinear: { dense_weight: number; sparse_weight: number } };

export interface HybridSearchRequest {
  dense_index?: string | null;
  dense_vector?: number[] | null;
  sparse_index?: string | null;
  sparse_vector?: [number, number][] | null;
  text_query?: string | null;
  fusion?: FusionStrategy | null;
  payload_filter?: PayloadFilter | null;
  top_k: number;
  nprobe?: number | null;
  ef_search?: number | null;
  consistent_read?: boolean;
  include_item?: boolean;
  explain: boolean;
}

export interface MultiVecSearchRequest {
  index_name: string;
  query_vectors: number[][];
  payload_filter?: PayloadFilter | null;
  top_k: number;
  consistent_read?: boolean;
  include_item?: boolean;
  explain: boolean;
}

export interface QueryPlanInfo {
  execution_path: string;
  estimated_candidates: number;
  selectivity_bps: number;
}

export interface HybridScoredItem {
  key: Record<string, unknown>;
  score: number;
  dense_rank?: number | null;
  sparse_rank?: number | null;
  item?: Record<string, unknown> | null;
}

export interface ScoredTableItem {
  key: Record<string, unknown>;
  score: number;
  dense_rank?: number | null;
  sparse_rank?: number | null;
  item?: Record<string, unknown> | null;
}

export interface HybridSearchResponse {
  table: string;
  table_id: number;
  items: HybridScoredItem[];
  plan: QueryPlanInfo | null;
}

export interface MultiVecSearchResponse {
  table: string;
  table_id: number;
  items: ScoredTableItem[];
  plan: QueryPlanInfo | null;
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

export interface AuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  actor_role: string;
  action: string;
  target: string;
  outcome?: string | null;
  detail?: string | null;
  entry_hash?: string | null;
}

export interface AuditLogReply {
  head_seq: number;
  head_hash?: string;
  entries: AuditEntry[];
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

export type ActionTier =
  | 'tier0_read_only'
  | 'tier1_safe_autonomous'
  | 'tier2_human_approval_required'
  | string;

export type PrescriptionStatus =
  | 'executed'
  | 'rolled_back'
  | 'pending_approval'
  | 'approved'
  | 'rejected'
  | 'suppressed_by_maintenance'
  | 'denied_by_policy'
  | 'advisory'
  | 'failed'
  | string;

export type VerificationOutcome =
  | { outcome: 'not_required' }
  | { outcome: 'passed'; detail: string }
  | { outcome: 'rolled_back'; reason: string }
  | { outcome: 'rollback_failed'; reason: string; rollback_error: string };

export interface ClusterFeatureVector {
  degraded_nodes: number;
  offline_nodes: number;
  max_disk_pressure_pct: number;
  max_mem_pressure_pct: number;
  p99_latency_ms: number;
  credit_stalls: number;
  sub_quorum_groups: number;
  scrub_lag_pct: number;
  subject: string;
  severity: string;
  kind: string;
  group_id?: string | null;
  standby_replica_id?: string | null;
}

export type Tier2ApprovalMode = 'auto_approve' | 'advisory' | 'manual_only';

export type ReviewVerdict = 'approve' | 'reject' | 'escalate_to_human';

export interface CircuitBreakerStatus {
  count: number;
  limit: number;
  remaining: number;
  tripped: boolean;
}

export interface DossierClusterSummary {
  cluster_id: string;
  term: number;
  revision: number;
  quorum_size: number;
  total_nodes: number;
  healthy_nodes: number;
  degraded_nodes: number;
  agents_summary: string;
  groups_summary: string;
}

export interface DossierTargetMetrics {
  target_id: string;
  disk_pressure_pct: number;
  mem_pressure_pct: number;
  repl_lag: number;
  scrub_pct: number;
  p99_ms: number;
  features: ClusterFeatureVector;
}

export interface DossierTimelineEvent {
  time_ms: number;
  severity: string;
  event_type: string;
  subject: string;
  summary: string;
}

export interface DossierMaintenanceStatus {
  in_flight: string[];
  conflict_detected: boolean;
  conflict_detail?: string | null;
}

export interface Tier2EvidenceDossier {
  cluster_summary: DossierClusterSummary;
  target_metrics: DossierTargetMetrics;
  recent_events: DossierTimelineEvent[];
  maintenance: DossierMaintenanceStatus;
  blast_radius: string;
  preflight_results: string[];
  rollback_plan: string;
  evidence_hash: string;
}

export interface Tier2AiReview {
  decision: ReviewVerdict | string;
  confidence_pct: number;
  reasoning: string;
  risk_checks: string[];
  model: string;
  actor: string;
  evidence_hash: string;
  reviewed_at_ms?: number;
  fallback_reason?: string | null;
}

export interface DecisionAiModeResponse {
  tier2_approval_mode: Tier2ApprovalMode;
  circuit_breaker: CircuitBreakerStatus;
}

export interface DecisionPrescription {
  prescription_id: string;
  incident_id: string;
  rule_id: string;
  title: string;
  root_cause: string;
  confidence_pct: number;
  tier: ActionTier;
  recommended_action: string;
  rollback_hint: string;
  status: PrescriptionStatus;
  approval_card_id?: string | null;
  verification?: VerificationOutcome | null;
  audit_seq: number;
  created_at_ms: number;
  features?: ClusterFeatureVector;
  dossier?: Tier2EvidenceDossier | null;
  ai_review?: Tier2AiReview | null;
}

export interface AutopilotPrescriptionsResponse {
  prescriptions: DecisionPrescription[];
  total?: number;
}

export interface AutopilotDecideRequest {
  alert?: AutopilotTicketPayload;
  cluster?: string;
  zone?: string;
  subject?: string;
  kind?: string;
  event_type?: string;
  severity?: HookSeverity | string;
  summary?: string;
  timestamp_ms?: number;
  details?: Record<string, unknown>;
}

export interface AutopilotDecideResponse {
  prescription?: DecisionPrescription;
  executed_tier1?: string[];
  blocked_cards?: AutopilotApprovalCard[];
  evidence?: unknown;
  suppressed_by_maintenance?: boolean;
  maintenance_marker_id?: string | null;
  tier2_approval_mode?: Tier2ApprovalMode | string;
  circuit_breaker?: CircuitBreakerStatus | null;
}

export interface AutopilotIncident {
  incident_id: string;
  cluster: string;
  zone: string;
  subject: string;
  max_severity: string;
  alert_count: number;
  suppressed_duplicates: number;
  latest_summary: string;
}

export interface AutopilotApprovalCard {
  card_id: string;
  incident_id?: string | null;
  action_name: string;
  status: 'pending' | 'approved' | 'rejected' | string;
  blast_radius: string;
  rollback_hint: string;
  evidence_summary: string;
  created_at_ms?: number;
  decided_by?: string | null;
  decided_at_ms?: number | null;
  decision_reason?: string | null;
  dossier?: Tier2EvidenceDossier | null;
  ai_review?: Tier2AiReview | null;
}

export interface AutopilotAuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  tier: string;
  action: string;
  status: string;
  entry_hash: string;
}

export interface AutopilotStatus {
  enabled?: boolean;
  configured?: boolean;
  native_decision_enabled?: boolean;
  llm_enabled?: boolean;
  mode?: string;
  tier2_approval_mode?: Tier2ApprovalMode | string;
  circuit_breaker?: CircuitBreakerStatus | null;
  provider?: string;
  standalone?: boolean;
  reason?: string;
  fast_model?: string;
  deep_model?: string;
  coalesce_window_secs?: number;
  incidents: AutopilotIncident[];
  cards: AutopilotApprovalCard[];
  prescriptions?: DecisionPrescription[];
  prescriptions_count?: number;
  pending_count?: number;
  audit_entries: AutopilotAuditEntry[];
  chain_valid?: boolean;
  audit_head_hash?: string | null;
}

export interface AutopilotContext {
  kind: 'node' | 'micro_store' | 'table' | 'cluster';
  id: string;
  summary?: string;
  metrics?: Record<string, unknown>;
}

export interface AutopilotAskResponse {
  configured?: boolean;
  mode?: string;
  answer: string;
  model_used?: string | null;
  escalated_to_deep?: boolean;
  steps_taken?: number;
  step_cap_reached?: boolean;
  blocked_cards?: AutopilotApprovalCard[];
  rejected_forbidden_tools?: string[];
  scrub_report?: { total_redactions?: number };
  suggested_prompts?: string[];
  prescriptions_referenced?: string[];
  audit_seq?: number | null;
  decision_status?: string | null;
  card?: AutopilotApprovalCard | null;
  execution_result?: unknown;
}

export interface AutopilotTicketPayload {
  subject: string;
  event_type: string;
  summary: string;
  cluster?: string;
  zone?: string;
  severity?: HookSeverity | string;
  timestamp_ms?: number;
  details?: Record<string, unknown>;
}

export interface ContainerRecord {
  kind: 'bucket' | 'share';
  name: string;
  id?: string;
  revision: string;
  can_delete: boolean;
}

export interface UserCatalogResponse {
  buckets?: string[];
  prefixes?: string[];
  objects?: BucketObject[];
  next_cursor?: string | null;
  can_create?: boolean;
  can_upload?: boolean;
  can_mkdir?: boolean;
  max_upload_bytes?: number;
  resumable?: boolean;
  s3_endpoint?: string | null;
  containers?: ContainerRecord[];
}

export interface BucketObject {
  key: string;
  size: number;
  modified_unix_seconds: number;
  version?: string;
  can_replace?: boolean;
  can_copy?: boolean;
  can_move?: boolean;
  can_delete?: boolean;
}

export interface ShareInfo {
  id: string;
  name: string;
  host: string;
  port: number;
  read_only: boolean;
  export_path?: string;
}

export interface SharesResponse {
  shares: ShareInfo[];
  can_create?: boolean;
  containers?: ContainerRecord[];
  dav_endpoint?: string | null;
}

export interface FileEntry {
  name: string;
  kind: 'file' | 'directory' | 'symlink' | 'prefix-marker';
  size: number;
  modified_unix_seconds: number;
  mode: number;
  uid: number;
  gid: number;
  version?: string;
  can_replace?: boolean;
  can_copy?: boolean;
  can_move?: boolean;
  can_delete?: boolean;
}

export interface FileListResponse {
  entries: FileEntry[];
  read_only?: boolean;
  can_upload?: boolean;
  can_mkdir?: boolean;
  max_upload_bytes?: number;
  resumable?: boolean;
  next_cursor?: string | null;
}

export interface RegistryImage {
  reference: string;
  digest: string;
  media_type: string;
  manifest_bytes: number;
  revision?: string;
}

export interface RegistryPlatform {
  os: string;
  architecture: string;
  variant?: string | null;
}

export interface RegistryLayer {
  digest: string;
  size: number;
  media_type: string;
}

export interface RegistryManifestDetail {
  image: RegistryImage;
  image_bytes: number | null;
  created?: string | null;
  artifact_type?: string | null;
  subject?: string | null;
  platforms: RegistryPlatform[];
  layers: RegistryLayer[];
  annotations?: Record<string, string>;
  manifest_preview: string;
  manifest_truncated: boolean;
  descriptors_truncated?: boolean;
}

export interface RegistryQueryResponse {
  configured: boolean;
  can_catalog?: boolean;
  can_create?: boolean;
  can_pull?: boolean;
  can_push?: boolean;
  can_delete?: boolean;
  endpoint?: string | null;
  pull_aliases?: string[];
  push_aliases?: string[];
  items: (string | RegistryImage)[];
  manifest?: RegistryManifestDetail;
  next_cursor?: string | null;
}

export interface UploadSource {
  name: string;
  size: number;
  modified: number;
  fingerprint: string;
  content_type: string;
}

export interface UploadSession {
  id: string;
  path: string;
  status: 'active' | 'completing' | 'done' | 'failed' | string;
  part_bytes: number;
  expires_at: number;
  source: UploadSource;
}

export interface UploadPart {
  number: number;
  size: number;
  sha256: string;
}

export interface UploadStatusResponse {
  session: UploadSession;
  parts: UploadPart[];
  next_part: number | null;
}

export interface UserUsageResponse {
  spaces: StorageSpaceUsage[];
  summary: StorageUsageSummary | null;
}

export interface DavCredentialsResponse {
  username: string;
  password: string;
  expires_at?: number;
}

export interface CopyObjectRequest {
  source_bucket: string;
  source_key: string;
  dest_bucket: string;
  dest_key: string;
  version?: string;
}

export interface PresignObjectRequest {
  bucket: string;
  key: string;
  method: 'GET' | 'PUT';
  expires_secs: number;
}

export interface PresignObjectResponse {
  url: string;
  method: string;
  expires_at?: number;
  expires_secs?: number;
}

export interface BucketIlmRuleSummary {
  id: string;
  prefix: string;
  action: string;
  after_days?: number;
  enabled: boolean;
}

export interface BucketQuotaIlmSummary {
  bucket: string;
  soft_bytes?: number | null;
  hard_bytes?: number | null;
  used_bytes?: number | null;
  object_count?: number | null;
  ilm_rules?: BucketIlmRuleSummary[];
}

export interface UserTableKeySpec {
  name: string;
  kind: 'S' | 'N' | 'B';
}

export interface UserTableVectorSpec {
  name: string;
  vector_attr: string;
  dimension: number;
  metric: 'cosine' | 'l2' | 'dot';
  quantization: 'rabitq4' | 'f32';
  nlist?: number;
}

export interface UserTableSparseSpec {
  name: string;
  attribute: string;
  metric: 'bm25' | 'splade';
  tokenizer?: 'standard' | 'whitespace';
}

export interface UserTablePayloadSpec {
  name: string;
  attribute: string;
  field_type: 'keyword' | 'integer' | 'float' | 'bool' | 'tags';
}

export interface UserTableMultiVecSpec {
  name: string;
  attribute: string;
  dimensions: number;
  metric: 'maxsim_cosine' | 'maxsim_dot';
  compression?: 'rabitq4' | 'f32';
}

export interface CreateUserTableRequest {
  name: string;
  partition_key: UserTableKeySpec;
  sort_key?: UserTableKeySpec | null;
  read_capacity_units?: number;
  write_capacity_units?: number;
  vector_indexes?: UserTableVectorSpec[];
  sparse_indexes?: UserTableSparseSpec[];
  payload_indexes?: UserTablePayloadSpec[];
  multi_vector_indexes?: UserTableMultiVecSpec[];
}

export interface UserTablesResponse {
  tables: TableOverviewView[];
  can_create?: boolean;
}

export type TableItemRecord = Record<string, unknown>;

export interface TableItemsQueryRequest {
  mode: 'get' | 'query' | 'scan';
  pk?: string;
  sk?: string;
  limit?: number;
  cursor?: string | null;
}

export interface TableItemsResponse {
  items: TableItemRecord[];
  count?: number;
  next_cursor?: string | null;
}

export interface UserVolume {
  id: string;
  pvc_name?: string | null;
  namespace?: string | null;
  capacity_bytes: number;
  used_bytes?: number | null;
  tier: string;
  storage_class?: string | null;
  mount_state: 'mounted' | 'attached' | 'detached' | 'provisioning' | string;
  attached_node?: string | null;
  volume_mode?: string;
  access_modes?: string[];
  created_at_ms?: number | null;
}

export interface UserVolumesResponse {
  volumes: UserVolume[];
  storage_classes?: string[];
}

export interface VolumeSnapshot {
  snap_id: string;
  volume_id: string;
  name?: string | null;
  size_bytes?: number | null;
  state?: string;
  created_at_ms?: number | null;
}

export interface VolumeSnapshotsResponse {
  snapshots: VolumeSnapshot[];
}

export interface StsCredentialsRequest {
  duration_secs: number;
  scope: 'all' | 's3' | 'dynamodb' | string;
  role_session_name?: string;
}

export interface StsCredentialsResponse {
  access_key_id: string;
  secret_access_key: string;
  session_token: string;
  expiration: string | number;
  scope?: string;
  arn?: string | null;
}

export interface UserEndpointsResponse {
  s3?: string | null;
  table?: string | null;
  dynamodb?: string | null;
  registry?: string | null;
  webdav?: string | null;
  nfs?: string | null;
}

export type BranchScopeKind = 'bucket' | 'table' | 'volume' | 'namespace';

export interface BranchScope {
  kind: BranchScopeKind;
  target: string;
}

export type AsOfPoint =
  | { kind: 'latest' }
  | { kind: 'generation'; value: number }
  | { kind: 'timestamp_ms'; value: number };

export type BranchStatus = 'active' | 'merged' | 'deleted';

export interface BranchRef {
  branch_id: string;
  parent_branch?: string | null;
  scope: BranchScope;
  base_generation: number;
  base_timestamp_ms: number;
  created_at_ms: number;
  overlay_key_count: number;
  status: BranchStatus;
}

export type BranchDiffKind = 'added' | 'modified' | 'deleted';

export interface BranchDiffEntry {
  key_hex: string;
  kind: BranchDiffKind;
  source_size?: number | null;
  target_size?: number | null;
}

export type MergeStrategy = 'fast_forward' | 'source_wins' | 'fail_on_conflict';

export interface MergeConflict {
  key_hex: string;
  source_kind: BranchDiffKind;
  source_size?: number | null;
  target_size?: number | null;
  reason: string;
}

export interface MergeReport {
  source_branch: string;
  target_branch: string;
  strategy: MergeStrategy;
  merged_keys: number;
  deleted_keys: number;
  overwritten_keys: number;
  conflicts: MergeConflict[];
  committed_generation?: number | null;
  merged_at_ms: number;
}

export interface CreateBranchRequest {
  branch_id: string;
  parent_branch?: string | null;
  scope: BranchScope;
  as_of?: AsOfPoint | null;
}

export interface DiffBranchRequest {
  source_branch: string;
  target_branch: string;
  prefix_hex?: string | null;
  limit?: number | null;
}

export interface MergeBranchRequest {
  source_branch: string;
  target_branch: string;
  strategy: MergeStrategy;
}

export interface BranchDiffResponse {
  source_branch: string;
  target_branch: string;
  entries: BranchDiffEntry[];
}

export type ProjectionSource =
  | { kind: 's3_bucket'; bucket: string; prefix: string }
  | { kind: 'oci_repository_tag'; repository: string; reference: string };

export type ProjectionMode =
  | { kind: 'read_only' }
  | { kind: 'cow_branch_overlay'; branch_id: string };

export interface ProjectionRbacScope {
  owner_principal: string;
  allowed_principals: string[];
  allow_read_roles: string[];
  allow_write_roles: string[];
  read_only_for_non_owners: boolean;
}

export interface ProjectionRef {
  projection_id: string;
  export_path: string;
  source: ProjectionSource;
  mode: ProjectionMode;
  rbac: ProjectionRbacScope;
  file_count: number;
  dir_count: number;
  total_bytes: number;
  copied_bytes: number;
  created_at_ms: number;
}

export interface CreateProjectionRequest {
  projection_id: string;
  export_path: string;
  source: ProjectionSource;
  mode: ProjectionMode;
}

export interface EmbedEndpointConfig {
  endpoint_url: string;
  model: string;
  api_key?: string | null;
  dimensions: number;
  allow_local_loopback?: boolean;
}

export interface AutoRagPolicy {
  policy_id: string;
  source_bucket: string;
  prefix_filter: string;
  target_table: string;
  vector_index_name?: string | null;
  sparse_index_name?: string | null;
  chunk_tokens: number;
  chunk_overlap: number;
  sparse_bm25: boolean;
  dense_embed?: EmbedEndpointConfig | null;
  max_object_bytes: number;
  enabled: boolean;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface AutoRagStats {
  policy_id: string;
  indexed_objects: number;
  indexed_chunks: number;
  skipped_unchanged_chunks: number;
  deleted_objects: number;
  failed_events: number;
  dlq_count: number;
  last_sync_ms: number;
  last_error?: string | null;
}

export interface AutoRagDlqEntry {
  entry_id: string;
  policy_id: string;
  event_type: string;
  bucket: string;
  object_key: string;
  error: string;
  retry_count: number;
  failed_at_ms: number;
}

export interface AutoRagStatusReply {
  policy: AutoRagPolicy;
  stats: AutoRagStats;
  dlq_entries: AutoRagDlqEntry[];
}

export interface CreateAutoRagPolicyRequest {
  policy_id: string;
  source_bucket: string;
  prefix_filter?: string;
  target_table: string;
  vector_index_name?: string | null;
  sparse_index_name?: string | null;
  chunk_tokens?: number;
  chunk_overlap?: number;
  sparse_bm25?: boolean;
  dense_embed?: EmbedEndpointConfig | null;
  max_object_bytes?: number;
  enabled?: boolean;
}

export interface AutoRagReplayResponse {
  policy_id: string;
  attempted: number;
  recovered: number;
  still_failing: number;
  replayed_ids: string[];
  status: AutoRagStatusReply;
}

export interface ShieldPolicy {
  enabled: boolean;
  compression_ratio_floor: number;
  min_burst_ops: number;
  min_burst_bytes: number;
  window_secs: number;
  auto_worm_freeze: boolean;
  auto_quarantine_principal: boolean;
  worm_retain_secs: number;
  exempt_principals: string[];
  exempt_buckets: string[];
}

export interface WormLockRecord {
  lock_id: string;
  scope: string;
  snapshot_id: string;
  branch_id?: string | null;
  base_generation: number;
  retain_until_ms: number;
  sealed_at_ms: number;
  reason: string;
  principal_id: string;
  sealed_by: string;
}

export interface QuarantinedPrincipal {
  principal_id: string;
  reason: string;
  incident_id: string;
  worm_lock_id?: string | null;
  quarantined_at_ms: number;
  quarantined_by: string;
}

export interface ShieldStatusReply {
  policy: ShieldPolicy;
  active_worm_locks: WormLockRecord[];
  quarantined_principals: QuarantinedPrincipal[];
  suspected_alerts_total: number;
}

export interface SealWormRequest {
  lock_id?: string | null;
  scope: string;
  snapshot_id: string;
  branch_id?: string | null;
  base_generation: number;
  retain_secs: number;
  principal_id: string;
  reason: string;
}

export interface RestoreWormRequest {
  lock_id: string;
  target_scope?: string | null;
  target_generation?: number | null;
  reason?: string | null;
}

export interface RestoreWormReply {
  restored: boolean;
  lock: WormLockRecord;
  target_scope: string;
  target_generation: number;
  restored_at_ms: number;
}

export interface QuarantineRequest {
  principal_id: string;
  reason: string;
  incident_id?: string | null;
  worm_lock_id?: string | null;
}

export interface UnquarantineReply {
  unquarantined: boolean;
  principal: QuarantinedPrincipal;
}
