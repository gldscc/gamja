import type {
  CandidateState,
  DeviceInfo,
  StorageSpaceUsage,
  StorageUsageSummary,
} from '../common';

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
