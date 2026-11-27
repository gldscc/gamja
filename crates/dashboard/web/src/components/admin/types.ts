import type { DetailTarget } from '@/components/shared/DetailSheet';
import type {
  CapacityWaterfall,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  ElasticMemorySummary,
  MicroStoreCell,
  OidcDiscoveryTestResp,
  OidcPreset,
  OverviewTelemetryBands,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  ScimRotateTokenResp,
  WorkloadMix,
} from '@/lib/types';

export type {
  CapacityWaterfall,
  ElasticMemorySummary,
  MicroStoreCell,
  OidcDiscoveryTestResp,
  OidcPreset,
  OverviewTelemetryBands,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  ScimRotateTokenResp,
  WorkloadMix,
};

export interface AdminViewsSharedProps {
  snapshot: ClusterSnapshot;
  telemetry: ClusterTelemetrySummary | null;
  csrfToken: string;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
  onRefresh: () => void;
}

export type ExtendedTelemetrySummary = ClusterTelemetrySummary & Partial<OverviewTelemetryBands>;

export interface NormalizedExternalAuthState {
  oidc: {
    enabled: boolean;
    preset: OidcPreset;
    issuer_url: string;
    client_id: string;
    client_secret_masked: string | null;
    admin_claim: string;
    admin_value: string;
  };
  saml: {
    enabled: boolean;
    idp_metadata_url: string;
    idp_metadata_xml: string;
    sp_entity_id: string;
    acs_url: string;
  };
  scim: {
    enabled: boolean;
    token_masked: string | null;
    scim_endpoint: string;
  };
  updated_at_ms: number;
}

export interface TenantQuota {
  tenant_id: string;
  soft_bytes: number;
  hard_bytes: number;
  max_iops: number;
  max_bandwidth_bps: number;
  warn_at_pct: number;
}

export type IlmAction =
  | { action: 'transition_cold'; after_days: number }
  | { action: 'expire'; after_days: number };

export interface IlmRule {
  id: string;
  prefix: string;
  action: IlmAction;
  enabled: boolean;
}

export interface IlmPolicy {
  policy_id: string;
  dataset: string;
  rules: IlmRule[];
  updated_at_ms: number;
}

export interface SnapshotSchedule {
  schedule_id: string;
  dataset: string;
  interval_secs: number;
  keep_last: number;
  max_age_secs: number;
  enabled: boolean;
  last_run_ms?: number | null;
}

export interface ExtendedErasureStatus {
  policy: 'auto' | { manual: unknown };
  healthy_nodes: number;
  parity_layout: string;
  node_tolerance: number;
  active_policy_id?: string;
  resolution: {
    tier1_replicas: number;
    tier2_scheme: string | null;
    single_node_disk_ec: boolean;
    upgrade_blocked_reason: string | null;
    next_upgrade_hint: string | null;
  };
}
