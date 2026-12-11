import * as React from 'react';
import { useBranchRequestScope } from '@/hooks/useBranchRequestScope';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useCursorPage } from '@/hooks/useCursorPage';
import {
  ApiError,
  containerCommand,
  getBucketQuotaIlmSummary,
  getCatalog,
  getUserUsage,
  settle,
  toError,
  uploadCommand,
} from '@/lib/api';
import type {
  BucketObject,
  BucketQuotaIlmSummary,
  ContainerRecord,
  UploadListResponse,
  UserCatalogResponse,
  UserUsageResponse,
} from '@/lib/types';
import { useBucketUploads } from './useBucketUploads';

export interface UseBucketsViewParams {
  csrfToken: string;
  selectedBucket: string | null;
  onBucketsLoaded?: (buckets: string[]) => void;
}

export function useBucketsView({
  csrfToken,
  selectedBucket,
  onBucketsLoaded,
}: UseBucketsViewParams) {
  const [buckets, setBuckets] = React.useState<string[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateBucket, setCanCreateBucket] = React.useState(false);
  const [s3Endpoint, setS3Endpoint] = React.useState<string | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [loadingBuckets, setLoadingBuckets] = React.useState(true);
  const [bucketsError, setBucketsError] = React.useState<Error | null>(null);
  const [bucketsUpdatedAt, setBucketsUpdatedAt] = React.useState<number | null>(null);
  const [usageError, setUsageError] = React.useState<Error | null>(null);

  const [prefix, setPrefix] = React.useState('');
  const [prefixInput, setPrefixInput] = React.useState('');
  const [selectedBranch, setBranch] = React.useState('main');
  const [asOfInput, setAsOf] = React.useState('');
  const [selectionTarget, setSelectionTarget] = React.useState(selectedBucket);
  if (selectionTarget !== selectedBucket) {
    setSelectionTarget(selectedBucket);
    setBranch('main');
    setAsOf('');
    setPrefix('');
    setPrefixInput('');
  }

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [deleteObjTarget, setDeleteObjTarget] = React.useState<BucketObject | null>(null);
  const [copyTarget, setCopyTarget] = React.useState<BucketObject | null>(null);
  const [presignTarget, setPresignTarget] = React.useState<BucketObject | null>(null);
  const [bucketSummary, setBucketSummary] = React.useState<BucketQuotaIlmSummary | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const bucketsReq = useLatestRequest();
  const summaryReq = useLatestRequest();

  const loadBuckets = React.useCallback(async () => {
    const token = bucketsReq.begin();
    setLoadingBuckets(true);
    try {
      const [cat, usageRes] = await Promise.all([getCatalog(), settle(getUserUsage())]);
      if (!bucketsReq.isCurrent(token)) return;
      const list = cat.buckets ?? [];
      setBuckets(list);
      setBucketsError(null);
      setBucketsUpdatedAt(Date.now());
      setS3Endpoint(cat.endpoint ?? null);
      if (usageRes.ok) setUsage(usageRes.value);
      setUsageError(usageRes.ok ? null : usageRes.error);
      onBucketsLoaded?.(list);

      try {
        const res = (await containerCommand(
          { operation: 'list', kind: 'bucket', name: '' },
          csrfToken,
        )) as { containers?: ContainerRecord[]; can_create?: boolean };
        if (!bucketsReq.isCurrent(token)) return;
        setContainers(res.containers ?? []);
        setCanCreateBucket(res.can_create === true);
      } catch (err) {
        if (!bucketsReq.isCurrent(token)) return;
        if (err instanceof ApiError && err.status === 404) {
          setContainers([]);
          setCanCreateBucket(false);
        }
      }
    } catch (err) {
      if (!bucketsReq.isCurrent(token)) return;
      setBucketsError(toError(err));
    } finally {
      if (bucketsReq.isCurrent(token)) {
        setLoadingBuckets(false);
      }
    }
  }, [bucketsReq, csrfToken, onBucketsLoaded]);

  const scope = useBranchRequestScope(selectedBucket, selectedBranch, asOfInput, prefix);

  React.useLayoutEffect(() => {
    setMkdirOpen(false);
    setDeleteObjTarget(null);
    setCopyTarget(null);
    setPresignTarget(null);
  }, [scope]);

  const objectsResource = useCursorPage<UserCatalogResponse>(
    scope.key,
    async (cursor, signal) => {
      const options = scope.optionsForDispatch();
      if (!selectedBucket || options === null) return null;
      return getCatalog(
        { bucket: selectedBucket, prefix, after: cursor, limit: 20, folders: true },
        { csrf: csrfToken, ...options, signal },
      );
    },
    [csrfToken, scope],
  );

  const catalogPage = objectsResource.data ?? null;
  // Upload availability is a catalog capability, not part of the object page's
  // cursor. Keep that capability for this scope while changing object pages.
  const [uploadSupport, setUploadSupport] = React.useState({ scope, resumable: false });
  const resumable = catalogPage
    ? Boolean(catalogPage.resumable)
    : uploadSupport.scope === scope && uploadSupport.resumable;
  if (uploadSupport.scope !== scope || uploadSupport.resumable !== resumable) {
    setUploadSupport({ scope, resumable });
  }

  const pendingUploadsResource = useCursorPage<UploadListResponse>(
    JSON.stringify([scope.key, resumable]),
    async (cursor, signal) => {
      if (!selectedBucket || !resumable || scope.optionsForDispatch() === null) return null;
      return uploadCommand<UploadListResponse>(
        { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: prefix },
        'list',
        { after: cursor },
        { signal },
      );
    },
    [csrfToken, scope],
  );

  async function loadObjects() {
    await Promise.all([
      objectsResource.reload(),
      ...(resumable ? [pendingUploadsResource.reload()] : []),
    ]);
  }

  async function restartObjects() {
    if (scope.optionsForDispatch() === null) return;
    await Promise.all([
      objectsResource.restart(),
      ...(resumable ? [pendingUploadsResource.restart()] : []),
    ]);
  }

  const loadingObjects =
    objectsResource.refreshing && Boolean(selectedBucket) && scope.options !== null;
  const objectsError = objectsResource.error;
  const objectsUpdatedAt = objectsResource.updatedAt;

  React.useEffect(() => {
    void loadBuckets();
  }, [loadBuckets]);

  React.useEffect(() => {
    setBucketSummary(null);
    if (selectedBucket) {
      void summaryReq.run(
        () => getBucketQuotaIlmSummary(selectedBucket),
        setBucketSummary,
        () => setBucketSummary(null),
      );
    } else {
      summaryReq.invalidate();
    }
  }, [selectedBucket, summaryReq]);

  const uploads = useBucketUploads({
    csrfToken,
    selectedBucket,
    prefix,
    catalogPage,
    onReloadObjects: restartObjects,
    canDispatch: () => scope.optionsForDispatch() !== null,
  });

  function navigatePrefix(nextPrefix: string) {
    if (!selectedBucket) return;
    setPrefix(nextPrefix);
    setPrefixInput(nextPrefix);
    if (nextPrefix === prefix) void loadObjects();
  }

  function setSelectedBranch(branch: string) {
    if (branch === selectedBranch) return;
    setBranch(branch);
    setPrefix('');
    setPrefixInput('');
  }

  function setAsOfInput(raw: string) {
    if (raw === asOfInput) return;
    setAsOf(raw);
    setPrefix('');
    setPrefixInput('');
  }

  // A completion from a closed scope must not close a newer scope's dialog.
  function setCurrentAction<T>(setter: (value: T) => void, value: T) {
    if (scope.optionsForDispatch() !== null) setter(value);
  }

  return {
    buckets,
    containers,
    canCreateBucket,
    s3Endpoint,
    usage,
    usageError,
    loadingBuckets,
    bucketsError,
    bucketsUpdatedAt,
    prefix,
    prefixInput,
    setPrefixInput,
    catalogPage,
    scopeKey: scope.key,
    objectNavigation: objectsResource.navigation,
    selectedBranch,
    setSelectedBranch,
    asOfInput,
    setAsOfInput,
    loadingObjects,
    objectsError,
    objectsUpdatedAt,
    pendingUploadsResource,
    mkdirOpen,
    setMkdirOpen: (value: boolean) => setCurrentAction(setMkdirOpen, value),
    deleteObjTarget,
    setDeleteObjTarget: (value: BucketObject | null) => setCurrentAction(setDeleteObjTarget, value),
    copyTarget,
    setCopyTarget: (value: BucketObject | null) => setCurrentAction(setCopyTarget, value),
    presignTarget,
    setPresignTarget: (value: BucketObject | null) => setCurrentAction(setPresignTarget, value),
    bucketSummary,
    mountOpen,
    setMountOpen,
    loadBuckets,
    loadObjects,
    restartObjects,
    navigatePrefix,
    ...uploads,
  };
}
