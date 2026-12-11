import type {
  BucketQuotaIlmSummary,
  CopyObjectRequest,
  FileListResponse,
  PresignObjectRequest,
  PresignObjectResponse,
  SharesResponse,
  UserCatalogResponse,
  UserUsageResponse,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions, withNotFoundFallback } from '../client';

export const getCatalog = (
  {
    bucket,
    prefix = '',
    after = null,
    limit = 20,
    folders = true,
  }: {
    bucket?: string;
    prefix?: string;
    after?: string | null;
    limit?: number;
    folders?: boolean;
  } = {},
  options: RequestOptions = {},
) => {
  const { csrf, ...requestOptions } = options;
  if (!bucket) return fetchJson<UserCatalogResponse>('/console/api/user/catalog', requestOptions);
  return jsonPost<UserCatalogResponse>(
    '/console/api/user/catalog',
    { bucket, prefix, after, limit, folders },
    csrf || '',
    requestOptions,
  );
};

export const getShares = (options?: RequestOptions) =>
  fetchJson<SharesResponse>('/console/api/user/files/shares', options);

export const getUserUsage = (options?: RequestOptions) =>
  fetchJson<UserUsageResponse>('/console/api/user/usage', options);

export const FILE_LIST_PAGE_SIZE = 20;

export const listFiles = (
  query: { share: string; path?: string; after?: string | null; limit?: number },
  options: RequestOptions = {},
) => {
  const { csrf, ...rest } = options;
  return jsonPost<FileListResponse>(
    '/console/api/user/files/list',
    { limit: FILE_LIST_PAGE_SIZE, ...query },
    csrf || '',
    rest,
  );
};

export const mkdir = (
  share: string,
  path: string,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options?: RequestOptions,
) => jsonPost<unknown>(`/console/api/user/${kind}/mkdir`, { share, path }, csrf, options);

export const storageCommand = (
  command: Record<string, unknown>,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(`/console/api/user/${kind}/command`, command, csrf, {
    ...options,
    timeoutMs: 600_000,
  });

export const containerCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>('/console/api/user/containers', command, csrf, options);

export const copyUserObject = (
  req: CopyObjectRequest,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  withNotFoundFallback(
    () => jsonPost<unknown>('/console/api/user/objects/copy', req, csrf, options),
    () =>
      storageCommand(
        {
          operation: 'copy',
          share: req.source_bucket,
          path: req.source_key,
          version: req.version ?? '',
          target_share: req.dest_bucket,
          target: req.dest_key,
        },
        csrf,
        'objects',
        options,
      ),
  );

export const presignUserObject = (
  req: PresignObjectRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<PresignObjectResponse>('/console/api/user/objects/presign', req, csrf, options);

export const getBucketQuotaIlmSummary = (bucket: string, options?: RequestOptions) =>
  fetchJson<BucketQuotaIlmSummary>(
    `/console/api/user/objects/summary?${new URLSearchParams({ bucket })}`,
    options,
  );

export const renameUserFile = (
  req: { share: string; path: string; target: string; version?: string },
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  withNotFoundFallback(
    () => jsonPost<unknown>('/console/api/user/files/rename', req, csrf, options),
    () =>
      storageCommand(
        {
          operation: 'move',
          share: req.share,
          path: req.path,
          version: req.version ?? '',
          target: req.target,
        },
        csrf,
        'files',
        options,
      ),
  );
