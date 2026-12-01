import type { HookConfig, HookDlqEntry, HookUpsertRequest } from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

export const getUserWebhooks = (options?: RequestOptions) =>
  fetchJson<{ hooks: HookConfig[] }>('/console/api/user/webhooks', options);

export const upsertUserWebhook = (
  hook: HookUpsertRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<HookConfig>('/console/api/user/webhooks', hook, csrf, options);

export const testUserWebhook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<{ ok: boolean }>('/console/api/user/webhooks/test', { hook_id: id }, csrf, options);

export const deleteUserWebhook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(
    `/console/api/user/webhooks/${encodeURIComponent(id)}/delete`,
    {},
    csrf,
    options,
  );

export const getUserWebhookDlq = (options?: RequestOptions) =>
  fetchJson<{ entries: HookDlqEntry[] }>('/console/api/user/webhooks/dlq', options);

export const replayUserWebhookDlq = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(
    `/console/api/user/webhooks/dlq/${encodeURIComponent(id)}/replay`,
    {},
    csrf,
    options,
  );
