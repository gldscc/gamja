import * as React from 'react';
import { parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { useToast } from '@/components/shared/notifications';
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
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
  const [loadingObjects, setLoadingObjects] = React.useState(false);
  const [pendingUploads, setPendingUploads] = React.useState<UploadSession[]>([]);

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [deleteObjTarget, setDeleteObjTarget] = React.useState<BucketObject | null>(null);
  const [copyTarget, setCopyTarget] = React.useState<BucketObject | null>(null);
  const [presignTarget, setPresignTarget] = React.useState<BucketObject | null>(null);
  const [bucketSummary, setBucketSummary] = React.useState<BucketQuotaIlmSummary | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetBucket, setMountTargetBucket] = React.useState<string | null>(null);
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

  const loadObjects = React.useCallback(
    async (bucket: string, targetPrefix: string, branch = selectedBranch, asOfRaw = asOfInput) => {
      const token = objectsReq.begin();
      setLoadingObjects(true);
      try {
        const asOfMs = parseAsOfMs(asOfRaw);
        const res = await getCatalog(
          {
            bucket,
            prefix: targetPrefix,
            after: null,
            limit: 200,
            folders: true,
          },
          {
            csrf: csrfToken,
            ...(branch && branch !== 'main' ? { branchName: branch } : {}),
            ...(asOfMs ? { asOfMs } : {}),
          },
        );
        if (!objectsReq.isCurrent(token)) return;
        setCatalogPage(res);
        setObjectPage(1);

        if (res.resumable) {
          try {
            const upRes = (await uploadCommand(
              { csrf: csrfToken, kind: 'objects', share: bucket, path: targetPrefix },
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
          toast('Access denied for bucket.', 'error');
        } else {
          toast('Failed to load bucket objects.', 'error');
        }
        setCatalogPage(null);
      } finally {
        if (objectsReq.isCurrent(token)) {
          setLoadingObjects(false);
        }
      }
    },
    [objectsReq, csrfToken, toast, selectedBranch, asOfInput],
  );

  React.useEffect(() => {
    void loadBuckets();
  }, [loadBuckets]);

  React.useEffect(() => {
    setSelectedBranch('main');
    setAsOfInput('');
  }, [selectedBucket]);

  React.useEffect(() => {
    if (selectedBucket) {
      setPrefix('');
      setPrefixInput('');
      setBucketSummary(null);
      void loadObjects(selectedBucket, '', selectedBranch, asOfInput);
      void summaryReq.run(
        () => getBucketQuotaIlmSummary(selectedBucket),
        setBucketSummary,
        () => setBucketSummary(null),
      );
    } else {
      objectsReq.invalidate();
      summaryReq.invalidate();
      setLoadingObjects(false);
      setCatalogPage(null);
      setPendingUploads([]);
      setBucketSummary(null);
    }
  }, [selectedBucket, selectedBranch, asOfInput, loadObjects, objectsReq, summaryReq]);

  const uploads = useBucketUploads({
    csrfToken,
    selectedBucket,
    prefix,
    catalogPage,
    onReloadObjects: loadObjects,
  });

  function navigatePrefix(nextPrefix: string) {
    if (!selectedBucket) return;
    setPrefix(nextPrefix);
    setPrefixInput(nextPrefix);
    void loadObjects(selectedBucket, nextPrefix);
  }

  function openMountForBucket(name: string) {
    setMountTargetBucket(name);
    setMountOpen(true);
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
    objectPage,
    setObjectPage,
    selectedBranch,
    setSelectedBranch,
    asOfInput,
    setAsOfInput,
    loadingObjects,
    pendingUploads,
    mkdirOpen,
    setMkdirOpen,
    deleteObjTarget,
    setDeleteObjTarget,
    copyTarget,
    setCopyTarget,
    presignTarget,
    setPresignTarget,
    bucketSummary,
    mountOpen,
    setMountOpen,
    mountTargetBucket,
    openMountForBucket,
    loadBuckets,
    loadObjects,
    navigatePrefix,
    ...uploads,
  };
}
