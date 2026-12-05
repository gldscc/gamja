import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  createUserProjection,
  deleteUserProjection,
  getUserEndpoints,
  listUserProjections,
  settle,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type {
  ProjectionMode,
  ProjectionRef,
  ProjectionSource,
  UserEndpointsResponse,
} from '@/lib/types';

export interface ProjectionMountTarget {
  kind: 's3_bucket' | 'oci_repository_tag';
  bucketOrRepo: string;
  prefixOrRef: string;
}

function sanitizeId(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return (cleaned || 'view').slice(0, 64);
}

export function formatProjectionSource(source: ProjectionSource): string {
  if (source.kind === 's3_bucket') {
    return source.prefix ? `s3://${source.bucket}/${source.prefix}` : `s3://${source.bucket}`;
  }
  return `oci://${source.repository}:${source.reference}`;
}

export interface UseProjectionMountParams {
  csrfToken: string;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  defaultTarget?: ProjectionMountTarget | null;
  mountOpen: boolean;
  onMountOpenChange: (open: boolean) => void;
}

export function useProjectionMount({
  csrfToken,
  sourceKind,
  defaultTarget,
  mountOpen,
  onMountOpenChange,
}: UseProjectionMountParams) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [projections, setProjections] = React.useState<ProjectionRef[]>([]);
  const [endpoints, setEndpoints] = React.useState<UserEndpointsResponse | null>(null);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [busy, setBusy] = React.useState(false);

  const [projectionId, setProjectionId] = React.useState('');
  const [exportPath, setExportPath] = React.useState('');
  const [targetName, setTargetName] = React.useState('');
  const [prefixOrRef, setPrefixOrRef] = React.useState('');
  const [modeKind, setModeKind] = React.useState<'read_only' | 'cow_branch_overlay'>('read_only');
  const [branchId, setBranchId] = React.useState('');
  const projectionsReq = useLatestRequest();

  const loadProjections = React.useCallback(async () => {
    await projectionsReq.run(
      () =>
        Promise.all([
          Promise.resolve(listUserProjections(sourceKind)).then((v) => (Array.isArray(v) ? v : [])),
          settle(Promise.resolve(getUserEndpoints())),
        ]),
      ([list, ep]) => {
        setProjections(list);
        // Endpoints are advisory mount hints: keep the last known value if this fetch failed.
        if (ep.ok) setEndpoints(ep.value ?? null);
      },
      () => setProjections([]),
    );
  }, [projectionsReq, sourceKind]);

  React.useEffect(() => {
    void loadProjections();
  }, [loadProjections]);

  const defaultBucketOrRepo = defaultTarget?.bucketOrRepo ?? '';
  const defaultPrefixOrRef =
    defaultTarget?.prefixOrRef ?? (sourceKind === 'oci_repository_tag' ? 'latest' : '');

  React.useEffect(() => {
    if (!mountOpen) return;
    const baseName = defaultBucketOrRepo;
    const sub = defaultPrefixOrRef;
    const idPrefix = sourceKind === 's3_bucket' ? 's3' : 'oci';
    const cleanTarget = sanitizeId(baseName || 'mount');
    setTargetName(baseName);
    setPrefixOrRef(sub);
    setProjectionId(`proj-${idPrefix}-${cleanTarget}`);
    setExportPath(
      baseName ? `/${idPrefix}/${baseName.replace(/^\/+/, '')}` : `/${idPrefix}/view`,
    );
    setModeKind('read_only');
    setBranchId(`exp/${cleanTarget}`);
  }, [mountOpen, defaultBucketOrRepo, defaultPrefixOrRef, sourceKind]);

  const visibleProjections = React.useMemo(() => {
    if (!defaultBucketOrRepo) return projections;
    return projections.filter((p) =>
      p.source.kind === 's3_bucket'
        ? p.source.bucket === defaultBucketOrRepo
        : p.source.repository === defaultBucketOrRepo,
    );
  }, [projections, defaultBucketOrRepo]);

  async function handleMount(event: React.FormEvent) {
    event.preventDefault();
    if (!projectionId.trim() || !exportPath.trim() || !targetName.trim() || busy) return;
    setBusy(true);
    try {
      const source: ProjectionSource =
        sourceKind === 's3_bucket'
          ? {
              kind: 's3_bucket',
              bucket: targetName.trim(),
              prefix: prefixOrRef.trim().replace(/^\/+/, ''),
            }
          : {
              kind: 'oci_repository_tag',
              repository: targetName.trim(),
              reference: prefixOrRef.trim() || 'latest',
            };
      const mode: ProjectionMode =
        modeKind === 'cow_branch_overlay'
          ? {
              kind: 'cow_branch_overlay',
              branch_id: branchId.trim() || `proj/${projectionId.trim()}`,
            }
          : { kind: 'read_only' };
      await createUserProjection(
        {
          projection_id: projectionId.trim(),
          export_path: exportPath.trim(),
          source,
          mode,
        },
        csrfToken,
      );
      toast(
        t('projections.toast_mounted', { id: projectionId.trim(), path: exportPath.trim() }),
        'success',
      );
      onMountOpenChange(false);
      await loadProjections();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        toast(t('projections.toast_source_denied'), 'error');
      } else if (err instanceof ApiError && err.status === 409) {
        toast(t('projections.toast_exists'), 'error');
      } else {
        toast(t('projections.toast_mount_failed'), 'error');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleUnmount(id: string) {
    if (busy) return;
    setBusy(true);
    try {
      await deleteUserProjection(id, csrfToken);
      toast(t('projections.toast_unmounted', { id }), 'success');
      await loadProjections();
    } catch (err) {
      toast(
        err instanceof ApiError && err.status === 403
          ? t('projections.toast_unmount_denied')
          : t('projections.toast_unmount_projection_failed'),
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  function copyExportPath(p: ProjectionRef) {
    const nfsPrefix = endpoints?.nfs ? `${endpoints.nfs.replace(/\/+$/, '')}:` : '';
    const text = nfsPrefix ? `${nfsPrefix}${p.export_path}` : p.export_path;
    void copy(text, { onSuccess: () => toast(t('projections.toast_copied', { text })) });
  }

  return {
    visibleProjections,
    endpoints,
    page,
    setPage,
    pageSize,
    setPageSize,
    busy,
    projectionId,
    setProjectionId,
    exportPath,
    setExportPath,
    targetName,
    setTargetName,
    prefixOrRef,
    setPrefixOrRef,
    modeKind,
    setModeKind,
    branchId,
    setBranchId,
    handleMount,
    handleUnmount,
    copyExportPath,
  };
}
