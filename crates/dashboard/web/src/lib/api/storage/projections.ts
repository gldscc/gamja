import type { CreateProjectionRequest, ProjectionRef } from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

type ProjectionSourceKind = 's3_bucket' | 'oci_repository_tag';

function projectionQueryString(sourceKind?: ProjectionSourceKind): string {
  if (!sourceKind) return '';
  return `?${new URLSearchParams({ source_kind: sourceKind }).toString()}`;
}

function createProjectionApi(scopePrefix: 'admin' | 'user') {
  const base = `/console/api/${scopePrefix}/projections`;
  return {
    list: async (
      sourceKind?: ProjectionSourceKind,
      options?: RequestOptions,
    ): Promise<ProjectionRef[]> => {
      const res = await fetchJson<{ projections: ProjectionRef[] }>(
        `${base}${projectionQueryString(sourceKind)}`,
        options,
      );
      return Array.isArray(res?.projections) ? res.projections : [];
    },
    create: (payload: CreateProjectionRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<ProjectionRef>(`${base}/create`, payload, csrf, options),
    remove: (projectionId: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ deleted: boolean; projection_id: string }>(
        `${base}/${encodeURIComponent(projectionId)}/delete`,
        {},
        csrf,
        options,
      ),
  };
}

const adminProjections = createProjectionApi('admin');
const userProjections = createProjectionApi('user');

export const listAdminProjections = adminProjections.list;
export const createAdminProjection = adminProjections.create;
export const deleteAdminProjection = adminProjections.remove;

export const listUserProjections = userProjections.list;
export const createUserProjection = userProjections.create;
export const deleteUserProjection = userProjections.remove;
