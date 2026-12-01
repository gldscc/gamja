import type {
  UserVolumesResponse,
  VolumeSnapshot,
  VolumeSnapshotsResponse,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

export const getUserVolumes = (options?: RequestOptions) =>
  fetchJson<UserVolumesResponse>('/console/api/user/volumes', options);

export const getUserVolumeSnapshots = (volumeId: string, options?: RequestOptions) =>
  fetchJson<VolumeSnapshotsResponse>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots`,
    options,
  );

export const createUserVolumeSnapshot = (
  volumeId: string,
  name: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<VolumeSnapshot>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots`,
    { name },
    csrf,
    options,
  );

export const restoreUserVolumeSnapshot = (
  volumeId: string,
  snapId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<unknown>(
    `/console/api/user/volumes/${encodeURIComponent(volumeId)}/snapshots/${encodeURIComponent(snapId)}/restore`,
    {},
    csrf,
    options,
  );
