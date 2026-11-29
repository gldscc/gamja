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
