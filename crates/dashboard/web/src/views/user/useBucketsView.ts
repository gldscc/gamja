import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useBranchRequestScope } from '@/hooks/useBranchRequestScope';
import { useLatestRequest } from '@/hooks/useLatestRequest';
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
import { t } from '@/lib/i18n';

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
  const { toast } = useToast();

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
  const [catalogPage, setCatalogPage] = React.useState<UserCatalogResponse | null>(null);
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
  const [loadingObjects, setLoadingObjects] = React.useState(false);
  const [pendingUploads, setPendingUploads] = React.useState<UploadSession[]>([]);

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [deleteObjTarget, setDeleteObjTarget] = React.useState<BucketObject | null>(null);
  const [copyTarget, setCopyTarget] = React.useState<BucketObject | null>(null);
  const [presignTarget, setPresignTarget] = React.useState<BucketObject | null>(null);
  const [bucketSummary, setBucketSummary] = React.useState<BucketQuotaIlmSummary | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const bucketsReq = useLatestRequest();
  const objectsReq = useLatestRequest();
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
      setS3Endpoint(cat.s3_endpoint ?? null);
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
  }, [bucketsReq, csrfToken, onBucketsLoaded, toast]);

  const scope = useBranchRequestScope(selectedBucket, selectedBranch, asOfInput, prefix);

  React.useLayoutEffect(() => {
    objectsReq.invalidate();
    setLoadingObjects(false);
    setCatalogPage(null);
    setPendingUploads([]);
    setObjectPage(1);
    setMkdirOpen(false);
    setDeleteObjTarget(null);
    setCopyTarget(null);
    setPresignTarget(null);
  }, [scope, objectsReq]);

  const loadObjects = React.useCallback(async () => {
    const options = scope.optionsForDispatch();
    if (!selectedBucket || options === null) return;
    const token = objectsReq.begin();
    setLoadingObjects(true);
    try {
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
        },
      );
      if (!objectsReq.isCurrent(token)) return;
      setCatalogPage(res);
      setObjectPage(1);

      if (res.resumable) {
        try {
          const upRes = (await uploadCommand(
            { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: prefix },
            'list',
          )) as unknown as { sessions?: UploadSession[] };
          if (!objectsReq.isCurrent(token)) return;
          setPendingUploads(upRes.sessions ?? []);
        } catch {
          if (!objectsReq.isCurrent(token)) return;
          setPendingUploads([]);
        }
      } else {
        setPendingUploads([]);
      }
    } catch (err) {
      if (!objectsReq.isCurrent(token)) return;
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        toast(t('buckets.access_denied'), 'error');
      } else {
        toast(t('buckets.objects_load_failed'), 'error');
      }
      setCatalogPage(null);
    } finally {
      if (objectsReq.isCurrent(token)) {
        setLoadingObjects(false);
      }
    }
  }, [objectsReq, csrfToken, toast, scope, selectedBucket, prefix]);

  React.useEffect(() => {
    void loadBuckets();
  }, [loadBuckets]);

  React.useEffect(() => {
    void loadObjects();
  }, [loadObjects]);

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
    pendingUploads,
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
