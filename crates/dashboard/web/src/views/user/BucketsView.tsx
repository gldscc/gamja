import * as React from 'react';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BranchTimeTravelBar, parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { useToast } from '@/components/shared/ToastProvider';
import { BucketListPanel } from '@/components/user/buckets/BucketListPanel';
import { ObjectActionDialogs } from '@/components/user/buckets/ObjectActionDialogs';
import { ObjectBrowserPanel } from '@/components/user/buckets/ObjectBrowserPanel';
import { Card, CardContent } from '@/components/ui/card';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  containerCommand,
  getBucketQuotaIlmSummary,
  getCatalog,
  getUserUsage,
  uploadCommand,
  uploadFile,
} from '@/lib/api';
import { byteText, formatUsageBytes, number } from '@/lib/format';
import type {
  BucketObject,
  BucketQuotaIlmSummary,
  ContainerRecord,
  Locale,
  UploadSession,
  UserCatalogResponse,
  UserUsageResponse,
} from '@/lib/types';
import { resumableUpload, SourceMismatchError } from '@/lib/upload';

export interface BucketsViewProps {
  csrfToken: string;
  locale: Locale;
  selectedBucket: string | null;
  onSelectBucket: (bucket: string | null) => void;
  onBucketsLoaded?: (buckets: string[]) => void;
}

export function BucketsView({
  csrfToken,
  locale,
  selectedBucket,
  onSelectBucket,
  onBucketsLoaded,
}: BucketsViewProps) {
  const { toast } = useToast();

  const [buckets, setBuckets] = React.useState<string[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateBucket, setCanCreateBucket] = React.useState(false);
  const [s3Endpoint, setS3Endpoint] = React.useState<string | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [loadingBuckets, setLoadingBuckets] = React.useState(true);

  const [prefix, setPrefix] = React.useState('');
  const [prefixInput, setPrefixInput] = React.useState('');
  const [catalogPage, setCatalogPage] = React.useState<UserCatalogResponse | null>(null);
  const [objectPage, setObjectPage] = React.useState(1);
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
  const [loadingObjects, setLoadingObjects] = React.useState(false);
  const [pendingUploads, setPendingUploads] = React.useState<UploadSession[]>([]);

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const [deleteObjTarget, setDeleteObjTarget] = React.useState<BucketObject | null>(null);
  const [copyTarget, setCopyTarget] = React.useState<BucketObject | null>(null);
  const [presignTarget, setPresignTarget] = React.useState<BucketObject | null>(null);
  const [bucketSummary, setBucketSummary] = React.useState<BucketQuotaIlmSummary | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetBucket, setMountTargetBucket] = React.useState<string | null>(null);
  const uploadAbortRef = React.useRef<AbortController | null>(null);
  const bucketsReq = useLatestRequest();
  const objectsReq = useLatestRequest();
  const summaryReq = useLatestRequest();

  const loadBuckets = React.useCallback(async () => {
    const token = bucketsReq.begin();
    setLoadingBuckets(true);
    try {
      const [cat, usageRes] = await Promise.all([
        getCatalog(),
        getUserUsage().catch(() => null),
      ]);
      if (!bucketsReq.isCurrent(token)) return;
      const list = cat.buckets ?? [];
      setBuckets(list);
      setS3Endpoint(cat.s3_endpoint ?? null);
      setUsage(usageRes);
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
    } catch {
      if (!bucketsReq.isCurrent(token)) return;
      toast('Failed to load buckets.', 'error');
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

  async function performUpload(file: File, resumeSession?: UploadSession) {
    if (!selectedBucket) return;
    const maxBytes = catalogPage?.max_upload_bytes ?? 0;
    if (maxBytes > 0 && file.size > maxBytes) {
      toast(`${file.name} exceeds max upload size (${byteText(maxBytes)}).`, 'error');
      return;
    }

    const targetKey = resumeSession?.path ?? `${prefix}${file.name}`;
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploadProgress(0);
    setUploadStatusText(`Preparing ${file.name}`);

    try {
      const useResumable =
        Boolean(resumeSession) || (catalogPage?.resumable && file.size > 8 * 1024 * 1024);
      if (useResumable) {
        await resumableUpload(
          { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: targetKey },
          file,
          {
            session: resumeSession,
            signal: controller.signal,
            onProgress: (ratio, text) => {
              setUploadProgress(Math.round(ratio * 100));
              setUploadStatusText(text);
            },
          },
        );
      } else {
        await uploadFile(selectedBucket, targetKey, file, csrfToken, {
          kind: 'objects',
          signal: controller.signal,
          onProgress: (ratio) => {
            setUploadProgress(Math.round(ratio * 100));
            setUploadStatusText(`Uploading ${file.name}`);
          },
        });
      }
      toast(`${file.name} uploaded.`, 'success');
      await loadObjects(selectedBucket, prefix);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        toast('Upload paused or canceled.', 'warning');
      } else if (err instanceof SourceMismatchError) {
        toast(err.message, 'error');
      } else {
        toast(`Upload failed for ${file.name}.`, 'error');
      }
    } finally {
      uploadAbortRef.current = null;
      setUploadProgress(null);
      setUploadStatusText('');
    }
  }

  async function handleDiscardUpload(session: UploadSession) {
    if (!selectedBucket) return;
    try {
      await uploadCommand(
        { csrf: csrfToken, kind: 'objects', share: selectedBucket, path: session.path },
        'abort',
        { id: session.id },
      );
      toast('Discarded unfinished upload.', 'success');
      await loadObjects(selectedBucket, prefix);
    } catch {
      toast('Failed to discard upload.', 'error');
    }
  }

  function navigatePrefix(nextPrefix: string) {
    if (!selectedBucket) return;
    setPrefix(nextPrefix);
    setPrefixInput(nextPrefix);
    void loadObjects(selectedBucket, nextPrefix);
  }

  if (!selectedBucket) {
    return (
      <div className="space-y-4">
        <BucketListPanel
          buckets={buckets}
          containers={containers}
          canCreateBucket={canCreateBucket}
          s3Endpoint={s3Endpoint}
          usage={usage}
          loadingBuckets={loadingBuckets}
          csrfToken={csrfToken}
          locale={locale}
          onSelectBucket={onSelectBucket}
          onMountBucket={(name) => {
            setMountTargetBucket(name);
            setMountOpen(true);
          }}
          onRefresh={loadBuckets}
        />

        <ProjectionMountSection
          csrfToken={csrfToken}
          locale={locale}
          sourceKind="s3_bucket"
          defaultTarget={
            mountTargetBucket
              ? { kind: 's3_bucket', bucketOrRepo: mountTargetBucket, prefixOrRef: '' }
              : null
          }
          mountOpen={mountOpen}
          onMountOpenChange={setMountOpen}
        />

        <AutoRagPanel
          scope="user"
          csrfToken={csrfToken}
          locale={locale}
          availableBuckets={buckets}
        />
      </div>
    );
  }

  const bucketSpace = usage?.spaces.find((s) => s.kind === 'bucket' && s.name === selectedBucket);
  const effectiveUsedBytes = bucketSummary?.used_bytes ?? bucketSpace?.logical_bytes ?? null;
  const effectiveObjCount = bucketSummary?.object_count ?? bucketSpace?.item_count ?? null;
  const ilmRules = bucketSummary?.ilm_rules ?? [];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] font-medium text-[#595959]">Bucket Usage</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {formatUsageBytes(effectiveUsedBytes, bucketSpace?.truncated)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] font-medium text-[#595959]">Objects</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {effectiveObjCount != null ? number(effectiveObjCount) : '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] font-medium text-[#595959]">Quota (Soft / Hard)</div>
            <div className="mt-1 font-mono-gamja text-xs font-semibold tabular-nums">
              {bucketSummary?.soft_bytes != null || bucketSummary?.hard_bytes != null
                ? `${byteText(bucketSummary?.soft_bytes)} / ${byteText(bucketSummary?.hard_bytes)}`
                : 'Default'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] font-medium text-[#595959]">ILM Lifecycle</div>
            <div className="mt-1 font-mono-gamja text-xs font-semibold tabular-nums">
              {ilmRules.length > 0
                ? `${ilmRules.filter((r) => r.enabled).length}/${ilmRules.length} active`
                : 'No rules'}
            </div>
          </CardContent>
        </Card>
      </div>

      <BranchTimeTravelBar
        csrfToken={csrfToken}
        locale={locale}
        scope={{ kind: 'bucket', target: selectedBucket }}
        selectedBranch={selectedBranch}
        onSelectBranch={setSelectedBranch}
        asOfInput={asOfInput}
        onAsOfInputChange={setAsOfInput}
      />

      <ObjectBrowserPanel
        selectedBucket={selectedBucket}
        prefix={prefix}
        prefixInput={prefixInput}
        onPrefixInputChange={setPrefixInput}
        onNavigatePrefix={navigatePrefix}
        catalogPage={catalogPage}
        loadingObjects={loadingObjects}
        objectPage={objectPage}
        onObjectPageChange={setObjectPage}
        uploadProgress={uploadProgress}
        uploadStatusText={uploadStatusText}
        onUploadFile={performUpload}
        onCancelUpload={() => uploadAbortRef.current?.abort()}
        pendingUploads={pendingUploads}
        onDiscardUpload={handleDiscardUpload}
        s3Endpoint={s3Endpoint}
        locale={locale}
        onBackToBuckets={() => onSelectBucket(null)}
        onMountBucket={() => {
          setMountTargetBucket(selectedBucket);
          setMountOpen(true);
        }}
        onOpenMkdir={() => setMkdirOpen(true)}
        onRefresh={() => loadObjects(selectedBucket, prefix)}
        onCopyObject={setCopyTarget}
        onPresignObject={setPresignTarget}
        onDeleteObject={setDeleteObjTarget}
      />

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="s3_bucket"
        defaultTarget={{
          kind: 's3_bucket',
          bucketOrRepo: mountTargetBucket ?? selectedBucket,
          prefixOrRef: prefix,
        }}
        mountOpen={mountOpen}
        onMountOpenChange={setMountOpen}
      />

      <AutoRagPanel
        scope="user"
        csrfToken={csrfToken}
        locale={locale}
        defaultBucket={selectedBucket}
        availableBuckets={buckets}
      />

      <ObjectActionDialogs
        selectedBucket={selectedBucket}
        prefix={prefix}
        buckets={buckets}
        csrfToken={csrfToken}
        locale={locale}
        mkdirOpen={mkdirOpen}
        onMkdirOpenChange={setMkdirOpen}
        deleteObjTarget={deleteObjTarget}
        onDeleteObjTargetChange={setDeleteObjTarget}
        copyTarget={copyTarget}
        onCopyTargetChange={setCopyTarget}
        presignTarget={presignTarget}
        onPresignTargetChange={setPresignTarget}
        onReloadObjects={() => loadObjects(selectedBucket, prefix)}
      />
    </div>
  );
}
