import type {
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  DoctorReport,
  ErasureStatus,
  HookConfig,
  HookDlqEntry,
  HookUpsertRequest,
  ManagementCommand,
  OutboxEventRecord,
  PreflightReport,
  RollupWindow,
  Snapshot,
} from '../types';
import { jsonPost, request, type RequestOptions } from './client';

// Snapshots & 4-Layer Guarded Admin Ops
export const getSnapshot = (options?: RequestOptions) =>
  request<Snapshot>('/console/api/snapshot', options);
export const getClusterSnapshot = (options?: RequestOptions) =>
  request<ClusterSnapshot>('/console/api/cluster/snapshot', options);

export const previewAdminOp = (op: ConsoleAdminOp, csrf: string, options?: RequestOptions) =>
  jsonPost<AdminOpPreviewReply>('/console/api/admin/ops/preview', { op }, csrf, options);

export const executeAdminOp = (
  op: ConsoleAdminOp,
  confirmationToken: string,
  confirmTarget: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<AdminOpExecuteReply>(
    '/console/api/admin/ops',
    {
      op,
      confirmation_token: confirmationToken,
      confirm_target: confirmTarget,
    },
    csrf,
    options,
  );

export const operate = (
  command: ManagementCommand,
  confirmation: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<{ id: number; name: string; state: string; progress: number | null; detail: string }>(
    '/console/api/operations',
    { command, confirmation },
    csrf,
    options,
  );

export const previewPlacement = (file: BodyInit, csrf: string, options?: RequestOptions) =>
  request<string>('/console/api/placement/preview', {
    ...options,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: file,
    responseType: 'text',
  });

// Ops Telemetry, Erasure, Doctor & Preflight
export const getErasureStatus = (options?: RequestOptions) =>
  request<ErasureStatus>('/console/api/ops/erasure', options);

export const getOpsTelemetry = (window: RollupWindow = '1m', options?: RequestOptions) =>
  request<ClusterTelemetrySummary>(
    `/console/api/ops/telemetry?${new URLSearchParams({ window })}`,
    options,
  );

export const getOpsDoctor = (options?: RequestOptions) =>
  request<DoctorReport>('/console/api/ops/doctor', options);

export const getOpsPreflight = (options?: RequestOptions) =>
  request<PreflightReport>('/console/api/ops/preflight', options);

// Outbox Events & Alert Hooks + DLQ
export const getOutboxEvents = (
  { since_seq = 0, limit = 50 }: { since_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  request<{ events: OutboxEventRecord[] }>(
    `/console/api/events/outbox?${new URLSearchParams({
      since_seq: String(since_seq),
      limit: String(limit),
    })}`,
    options,
  );

export function subscribeOutboxStream(
  sinceSeq: number,
  onEvent: (record: OutboxEventRecord) => void,
  onError?: () => void,
): EventSource | null {
  if (typeof EventSource === 'undefined') return null;
  const src = new EventSource(`/console/api/events/stream?since_seq=${sinceSeq}`);
  src.addEventListener('cloudevent', (ev) => {
    try {
      const rec = JSON.parse((ev as MessageEvent).data) as OutboxEventRecord;
      if (rec) onEvent(rec);
    } catch {
      // Ignore malformed frames.
    }
  });
  src.onerror = () => {
    onError?.();
  };
  return src;
}

export const getHooks = (options?: RequestOptions) =>
  request<{ hooks: HookConfig[] }>('/console/api/hooks', options);

export const upsertHook = (hook: HookUpsertRequest, csrf: string, options?: RequestOptions) =>
  jsonPost<HookConfig>('/console/api/hooks', hook, csrf, options);

export const deleteHook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/hooks/${encodeURIComponent(id)}/delete`, {}, csrf, options);

export const testHook = (payload: { hook_id: string }, csrf: string, options?: RequestOptions) =>
  jsonPost<{ ok: boolean }>('/console/api/hooks/test', payload, csrf, options);

export const getHookDlq = (options?: RequestOptions) =>
  request<{ entries: HookDlqEntry[] }>('/console/api/hooks/dlq', options);

export const replayHookDlq = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/hooks/dlq/${encodeURIComponent(id)}/replay`, {}, csrf, options);
