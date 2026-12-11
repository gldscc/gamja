import * as React from 'react';
import { useBranchRequestScope } from '@/hooks/useBranchRequestScope';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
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
  UploadSession,
  UserCatalogResponse,
  UserUsageResponse,
} from '@/lib/types';
import { useBucketUploads } from './useBucketUploads';

interface ObjectsResourceData {
  catalogPage: UserCatalogResponse | null;
  pendingUploads: UploadSession[];
  pendingUploadsError: Error | null;
  pendingUploadsUpdatedAt: number | null;
}

const EMPTY_OBJECTS_DATA: ObjectsResourceData = {
  catalogPage: null,
  pendingUploads: [],
  pendingUploadsError: null,
  pendingUploadsUpdatedAt: null,
};

function reconcileObjectsData(
  prev: ObjectsResourceData | undefined,
  loaded: ObjectsResourceData,
): ObjectsResourceData {
  if (!loaded.pendingUploadsError || !prev) return loaded;
  return {
    ...loaded,
    pendingUploads: prev.pendingUploads,
    pendingUploadsUpdatedAt: prev.pendingUploadsUpdatedAt,
  };
}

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
  const [objectPage, setObjectPage] = React.useState(1);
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
    setObjectPage(1);
    setMkdirOpen(false);
    setDeleteObjTarget(null);
    setCopyTarget(null);
    setPresignTarget(null);
  }, [scope]);

  const objectsResource = useResource<ObjectsResourceData>(
    async ({ signal }) => {
      const options = scope.optionsForDispatch();
      if (!selectedBucket || options === null) return EMPTY_OBJECTS_DATA;
      const res = await getCatalog(
        {
          bucket: selectedBucket,
          prefix,
          after: null,
          limit: 200,
          folders: true,
        },
        {
          csrf: csrfToken,
          ...options,
          signal,
        },
      );
      // A retired catalog response must not dispatch a dependent request.
      signal.throwIfAborted();
      if (!res.resumable) {
        return {
          catalogPage: res,
          pendingUploads: [],
          pendingUploadsError: null,
          pendingUploadsUpdatedAt: null,
        };
      }
      const upRes = await settle(
        uploadCommand<{ sessions?: UploadSession[] }>(
          { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: prefix },
          'list',
          {},
          { signal },
        ),
      );
      return upRes.ok
        ? {
            catalogPage: res,
            pendingUploads: upRes.value.sessions ?? [],
            pendingUploadsError: null,
            pendingUploadsUpdatedAt: Date.now(),
          }
        : {
            catalogPage: res,
            pendingUploads: [],
            pendingUploadsError: upRes.error,
            pendingUploadsUpdatedAt: null,
          };
    },
    [csrfToken, scope, selectedBucket, prefix],
    { key: scope.key, reconcile: reconcileObjectsData },
  );

  const loadObjects = objectsResource.reload;
  const objectsData = objectsResource.data ?? EMPTY_OBJECTS_DATA;
  const catalogPage = objectsData.catalogPage;
  const pendingUploads = objectsData.pendingUploads;
  const pendingUploadsError = objectsData.pendingUploadsError;
  const pendingUploadsUpdatedAt = objectsData.pendingUploadsUpdatedAt;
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
    onReloadObjects: loadObjects,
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
    objectPage,
    setObjectPage,
    selectedBranch,
    setSelectedBranch,
    asOfInput,
    setAsOfInput,
    loadingObjects,
    objectsError,
    objectsUpdatedAt,
    pendingUploads,
    pendingUploadsError,
    pendingUploadsUpdatedAt,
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
    navigatePrefix,
    ...uploads,
  };
}
