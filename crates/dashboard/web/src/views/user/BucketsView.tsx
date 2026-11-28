import * as React from 'react';
import {
  ChevronRight,
  Copy,
  Download,
  Files,
  Folder,
  FolderPlus,
  HardDrive,
  Layers,
  Link2,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BranchTimeTravelBar, parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  containerCommand,
  copyUserObject,
  getBucketQuotaIlmSummary,
  getCatalog,
  getUserUsage,
  mkdir,
  presignUserObject,
  storageCommand,
  uploadCommand,
  uploadFile,
} from '@/lib/api';
import { byteText, formatUsageBytes, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  BucketObject,
  BucketQuotaIlmSummary,
  ContainerRecord,
  Locale,
  PresignObjectResponse,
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

type ObjectRow =
  | { kind: 'prefix'; name: string; fullPrefix: string }
  | { kind: 'object'; name: string; obj: BucketObject };

function formatUnixUtc(seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return '-';
  return new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

export function BucketsView({
  csrfToken,
  locale,
  selectedBucket,
  onSelectBucket,
  onBucketsLoaded,
}: BucketsViewProps) {
  const { toast } = useToast();

  // Bucket list state
  const [buckets, setBuckets] = React.useState<string[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateBucket, setCanCreateBucket] = React.useState(false);
  const [s3Endpoint, setS3Endpoint] = React.useState<string | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [bucketFilter, setBucketFilter] = React.useState('');
  const [bucketPage, setBucketPage] = React.useState(1);
  const [bucketPageSize, setBucketPageSize] = React.useState(10);
  const [loadingBuckets, setLoadingBuckets] = React.useState(true);

  // Create / delete bucket state
  const [createBucketOpen, setCreateBucketOpen] = React.useState(false);
  const [newBucketName, setNewBucketName] = React.useState('');
  const [bucketBusy, setBucketBusy] = React.useState(false);
  const [bucketError, setBucketError] = React.useState('');
  const [deleteBucketTarget, setDeleteBucketTarget] = React.useState<ContainerRecord | null>(null);

  // Object browser state
  const [prefix, setPrefix] = React.useState('');
  const [prefixInput, setPrefixInput] = React.useState('');
  const [catalogPage, setCatalogPage] = React.useState<UserCatalogResponse | null>(null);
  const [objectPage, setObjectPage] = React.useState(1);
  const [objectPageSize, setObjectPageSize] = React.useState(10);
  const [selectedBranch, setSelectedBranch] = React.useState('main');
  const [asOfInput, setAsOfInput] = React.useState('');
  const [loadingObjects, setLoadingObjects] = React.useState(false);
  const [pendingUploads, setPendingUploads] = React.useState<UploadSession[]>([]);

  // Folder & Upload & Delete & Copy & Presign object state
  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [folderName, setFolderName] = React.useState('');
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const [deleteObjTarget, setDeleteObjTarget] = React.useState<BucketObject | null>(null);
  const [resumeSessionTarget, setResumeSessionTarget] = React.useState<UploadSession | null>(null);
  const [bucketSummary, setBucketSummary] = React.useState<BucketQuotaIlmSummary | null>(null);

  const [copyTarget, setCopyTarget] = React.useState<BucketObject | null>(null);
  const [copyDestBucket, setCopyDestBucket] = React.useState('');
  const [copyDestKey, setCopyDestKey] = React.useState('');

  const [presignTarget, setPresignTarget] = React.useState<BucketObject | null>(null);
  const [presignMethod, setPresignMethod] = React.useState<'GET' | 'PUT'>('GET');
  const [presignTtlSecs, setPresignTtlSecs] = React.useState('3600');
  const [presignResult, setPresignResult] = React.useState<PresignObjectResponse | null>(null);
  const [presignBusy, setPresignBusy] = React.useState(false);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetBucket, setMountTargetBucket] = React.useState<string | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const resumeInputRef = React.useRef<HTMLInputElement>(null);
  const uploadAbortRef = React.useRef<AbortController | null>(null);

  const loadBuckets = React.useCallback(async () => {
    setLoadingBuckets(true);
    try {
      const [cat, usageRes] = await Promise.all([
        getCatalog(),
        getUserUsage().catch(() => null),
      ]);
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
        setContainers(res.containers ?? []);
        setCanCreateBucket(res.can_create === true);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          setContainers([]);
          setCanCreateBucket(false);
        }
      }
    } catch {
      toast('Failed to load buckets.', 'error');
    } finally {
      setLoadingBuckets(false);
    }
  }, [csrfToken, onBucketsLoaded, toast]);

  const loadObjects = React.useCallback(
    async (bucket: string, targetPrefix: string, branch = selectedBranch, asOfRaw = asOfInput) => {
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
        setCatalogPage(res);
        setObjectPage(1);

        if (res.resumable) {
          try {
            const upRes = (await uploadCommand(
              { csrf: csrfToken, kind: 'objects', share: bucket, path: targetPrefix },
              'list',
            )) as unknown as { sessions?: UploadSession[] };
            setPendingUploads(upRes.sessions ?? []);
          } catch {
            setPendingUploads([]);
          }
        } else {
          setPendingUploads([]);
        }
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          toast('Access denied for bucket.', 'error');
        } else {
          toast('Failed to load bucket objects.', 'error');
        }
        setCatalogPage(null);
      } finally {
        setLoadingObjects(false);
      }
    },
    [csrfToken, toast, selectedBranch, asOfInput],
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
      void getBucketQuotaIlmSummary(selectedBucket)
        .then(setBucketSummary)
        .catch(() => setBucketSummary(null));
    } else {
      setCatalogPage(null);
      setPendingUploads([]);
      setBucketSummary(null);
    }
  }, [selectedBucket, selectedBranch, asOfInput, loadObjects]);

  async function handleCreateBucket(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newBucketName.trim();
    if (!trimmed || bucketBusy) return;
    setBucketBusy(true);
    setBucketError('');
    try {
      await containerCommand({ operation: 'create', kind: 'bucket', name: trimmed }, csrfToken);
      setCreateBucketOpen(false);
      setNewBucketName('');
      toast(`Bucket ${trimmed} created.`, 'success');
      await loadBuckets();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setBucketError('Bucket already exists.');
      } else if (err instanceof ApiError && err.status === 403) {
        setBucketError('Access denied for this bucket name.');
      } else {
        setBucketError('Check bucket name (3-63 lowercase alphanumeric or hyphen).');
      }
    } finally {
      setBucketBusy(false);
    }
  }

  async function handleDeleteBucket() {
    if (!deleteBucketTarget || bucketBusy) return;
    setBucketBusy(true);
    try {
      await containerCommand(
        {
          operation: 'delete',
          kind: 'bucket',
          name: deleteBucketTarget.name,
          revision: deleteBucketTarget.revision,
        },
        csrfToken,
      );
      toast(`Bucket ${deleteBucketTarget.name} deleted.`, 'success');
      setDeleteBucketTarget(null);
      await loadBuckets();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast('Bucket is not empty or has unfinished uploads.', 'error');
      } else {
        toast('Failed to delete bucket.', 'error');
      }
    } finally {
      setBucketBusy(false);
    }
  }

  async function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedBucket || !folderName.trim() || bucketBusy) return;
    const clean = folderName.trim().replace(/^\/+|\/+$/g, '');
    if (!clean || clean.includes('/')) {
      toast('Enter a single folder name without slashes.', 'error');
      return;
    }
    setBucketBusy(true);
    try {
      await mkdir(selectedBucket, `${prefix}${clean}`, csrfToken, 'objects');
      setMkdirOpen(false);
      setFolderName('');
      toast('Folder created.', 'success');
      await loadObjects(selectedBucket, prefix);
    } catch {
      toast('Failed to create folder.', 'error');
    } finally {
      setBucketBusy(false);
    }
  }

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
      const useResumable = Boolean(resumeSession) || (catalogPage?.resumable && file.size > 8 * 1024 * 1024);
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
      setResumeSessionTarget(null);
    }
  }

  async function handleDeleteObject() {
    if (!selectedBucket || !deleteObjTarget || bucketBusy) return;
    setBucketBusy(true);
    try {
      await storageCommand(
        {
          operation: 'delete',
          share: selectedBucket,
          path: deleteObjTarget.key,
          version: deleteObjTarget.version,
        },
        csrfToken,
        'objects',
      );
      toast(`Deleted ${deleteObjTarget.key}.`, 'success');
      setDeleteObjTarget(null);
      await loadObjects(selectedBucket, prefix);
    } catch {
      toast('Failed to delete object.', 'error');
    } finally {
      setBucketBusy(false);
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

  async function handleCopyObject(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedBucket || !copyTarget || !copyDestBucket || !copyDestKey.trim() || bucketBusy) {
      return;
    }
    setBucketBusy(true);
    try {
      await copyUserObject(
        {
          source_bucket: selectedBucket,
          source_key: copyTarget.key,
          dest_bucket: copyDestBucket,
          dest_key: copyDestKey.trim(),
          version: copyTarget.version,
        },
        csrfToken,
      );
      toast(`Copied to ${copyDestBucket}/${copyDestKey.trim()}.`, 'success');
      setCopyTarget(null);
      await loadObjects(selectedBucket, prefix);
    } catch (err) {
      toast(err instanceof ApiError ? `Copy failed (${err.status}).` : 'Copy failed.', 'error');
    } finally {
      setBucketBusy(false);
    }
  }

  async function handlePresignObject(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedBucket || !presignTarget || presignBusy) return;
    setPresignBusy(true);
    try {
      const ttl = Math.min(604800, Math.max(60, Number(presignTtlSecs) || 3600));
      const res = await presignUserObject(
        {
          bucket: selectedBucket,
          key: presignTarget.key,
          method: presignMethod,
          expires_secs: ttl,
        },
        csrfToken,
      );
      setPresignResult(res);
      toast('Presigned URL generated.', 'success');
    } catch (err) {
      toast(
        err instanceof ApiError
          ? `Presign unavailable (${err.status}).`
          : 'Failed to generate presigned URL.',
        'error',
      );
    } finally {
      setPresignBusy(false);
    }
  }

  function navigatePrefix(nextPrefix: string) {
    if (!selectedBucket) return;
    setPrefix(nextPrefix);
    setPrefixInput(nextPrefix);
    void loadObjects(selectedBucket, nextPrefix);
  }

  // Bucket list view
  if (!selectedBucket) {
    const filteredBuckets = buckets.filter((b) =>
      (b ?? '').toLowerCase().includes(bucketFilter.trim().toLowerCase()),
    );
    const pagedBuckets = paginateSlice(filteredBuckets, bucketPage, bucketPageSize);
    const summary = usage?.summary;

    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium text-[#595959]">
                {t('user.buckets', undefined, locale)}
              </div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
                {number(buckets.length)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium text-[#595959]">
                {t('usage.buckets_logical', undefined, locale)}
              </div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums">
                {formatUsageBytes(summary?.bucket_logical_bytes ?? null, summary?.truncated)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium text-[#595959]">S3 Endpoint</div>
              <div className="mt-1 truncate font-mono-gamja text-xs font-medium text-[#161616]">
                {s3Endpoint || '-'}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card className="overflow-hidden">
          <CardHeader className="flex-wrap">
            <CardTitle>{t('user.buckets', undefined, locale)}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
                <Input
                  value={bucketFilter}
                  onChange={(e) => {
                    setBucketFilter(e.target.value);
                    setBucketPage(1);
                  }}
                  placeholder={t('filter.search', undefined, locale)}
                  aria-label="Filter buckets"
                  className="pl-8 text-xs"
                />
              </div>
              {canCreateBucket && (
                <Button variant="primary" size="sm" onClick={() => setCreateBucketOpen(true)}>
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t('user.new_bucket', undefined, locale)}</span>
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadBuckets()}
                disabled={loadingBuckets}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t('nav.refresh', undefined, locale)}</span>
              </Button>
            </div>
          </CardHeader>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Bucket</TableHead>
                <TableHead>Logical Usage</TableHead>
                <TableHead>Objects</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedBuckets.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-xs text-[#595959]">
                    {loadingBuckets ? 'Loading buckets...' : 'No accessible buckets found.'}
                  </TableCell>
                </TableRow>
              ) : (
                pagedBuckets.rows.map((name) => {
                  const rec = containers.find((c) => c.kind === 'bucket' && c.name === name);
                  const sp = usage?.spaces.find((s) => s.kind === 'bucket' && s.name === name);
                  return (
                    <TableRow key={name}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => onSelectBucket(name)}
                          className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                        >
                          <HardDrive className="h-3.5 w-3.5 text-[#595959]" />
                          <span>{name}</span>
                          <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                        </button>
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums">
                        {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums">
                        {sp?.item_count != null ? number(sp.item_count) : '-'}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setMountTargetBucket(name);
                              setMountOpen(true);
                            }}
                            aria-label={`Mount bucket ${name}`}
                          >
                            <Layers className="h-3.5 w-3.5" />
                            <span>{t('projections.mount_action', undefined, locale)}</span>
                          </Button>
                          {rec?.can_delete && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                              onClick={() => setDeleteBucketTarget(rec)}
                              aria-label={`Delete bucket ${name}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>

          <PaginationBar
            total={filteredBuckets.length}
            page={pagedBuckets.window.page}
            pageSize={bucketPageSize}
            onPageChange={setBucketPage}
            onPageSizeChange={setBucketPageSize}
            ariaLabel="Buckets pagination"
          />
        </Card>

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

        <Dialog open={createBucketOpen} onOpenChange={setCreateBucketOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('user.new_bucket', undefined, locale)}</DialogTitle>
              <DialogDescription>Enter a lowercase S3 bucket name.</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreateBucket} className="space-y-3">
              <Input
                value={newBucketName}
                onChange={(e) => setNewBucketName(e.target.value)}
                placeholder="project-data"
                minLength={3}
                maxLength={63}
                required
                autoComplete="off"
              />
              {bucketError && (
                <div className="rounded-md border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
                  {bucketError}
                </div>
              )}
              <DialogFooter>
                <Button variant="secondary" onClick={() => setCreateBucketOpen(false)}>
                  {t('op.cancel', undefined, locale)}
                </Button>
                <Button type="submit" variant="primary" disabled={bucketBusy || !newBucketName.trim()}>
                  {t('user.create', undefined, locale)}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        <AlertDialog
          open={Boolean(deleteBucketTarget)}
          onOpenChange={(open) => {
            if (!open) setDeleteBucketTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete bucket</AlertDialogTitle>
              <AlertDialogDescription>
                Delete empty bucket {deleteBucketTarget?.name}?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
              <AlertDialogAction variant="danger" onClick={() => void handleDeleteBucket()}>
                {t('user.delete', undefined, locale)}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    );
  }

  // Object Explorer view
  const folderRows: ObjectRow[] = (catalogPage?.prefixes ?? []).map((p) => ({
    kind: 'prefix',
    name: p.slice(prefix.length) || p,
    fullPrefix: p,
  }));
  const objectRows: ObjectRow[] = (catalogPage?.objects ?? [])
    .filter((o) => !(prefix.endsWith('/') && o.key === prefix && o.size === 0))
    .map((obj) => ({
      kind: 'object',
      name: obj.key.slice(prefix.length) || obj.key,
      obj,
    }));
  const allRows = [...folderRows, ...objectRows];
  const pagedRows = paginateSlice(allRows, objectPage, objectPageSize);

  const prefixParts = prefix.split('/').filter(Boolean);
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

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectBucket(null)}>
            {t('user.buckets', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <button
            type="button"
            onClick={() => navigatePrefix('')}
            className="rounded px-1.5 py-0.5 font-mono-gamja font-semibold text-[#161616] hover:bg-[#f3f3f3]"
          >
            {selectedBucket}
          </button>
          {prefixParts.map((part, idx) => {
            const partPath = `${prefixParts.slice(0, idx + 1).join('/')}/`;
            return (
              <React.Fragment key={partPath}>
                <span className="text-[#595959]">/</span>
                <button
                  type="button"
                  onClick={() => navigatePrefix(partPath)}
                  className="rounded px-1.5 py-0.5 font-mono-gamja text-[#161616] hover:bg-[#f3f3f3]"
                >
                  {part}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setMountTargetBucket(selectedBucket);
              setMountOpen(true);
            }}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>{t('projections.mount_action', undefined, locale)}</span>
          </Button>
          {catalogPage?.can_mkdir && (
            <Button variant="secondary" size="sm" onClick={() => setMkdirOpen(true)}>
              <FolderPlus className="h-3.5 w-3.5" />
              <span>{t('user.new_folder', undefined, locale)}</span>
            </Button>
          )}
          {catalogPage?.can_upload && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void performUpload(file);
                }}
              />
              <Button
                variant="primary"
                size="sm"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploadProgress !== null}
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{t('user.upload', undefined, locale)}</span>
              </Button>
            </>
          )}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void loadObjects(selectedBucket, prefix)}
            disabled={loadingObjects}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </div>

      {uploadProgress !== null && (
        <Card>
          <CardContent className="space-y-2 p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-[#161616]">{uploadStatusText}</span>
              <div className="flex items-center gap-2">
                <span className="font-mono-gamja tabular-nums text-[#595959]">
                  {uploadProgress}%
                </span>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => uploadAbortRef.current?.abort()}
                >
                  Cancel
                </Button>
              </div>
            </div>
            <progress
              value={uploadProgress}
              max={100}
              className="h-1.5 w-full overflow-hidden rounded-full bg-[#e7e7e7] [&::-moz-progress-bar]:bg-[#161616] [&::-webkit-progress-bar]:bg-[#e7e7e7] [&::-webkit-progress-value]:bg-[#161616]"
            />
          </CardContent>
        </Card>
      )}

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.objects', undefined, locale)}</CardTitle>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              navigatePrefix(prefixInput);
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={prefixInput}
              onChange={(e) => setPrefixInput(e.target.value)}
              placeholder="Filter by key prefix..."
              aria-label="Key prefix"
              className="w-56 font-mono-gamja text-xs"
            />
            <Button type="submit" variant="secondary" size="sm">
              Search
            </Button>
          </form>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Size</TableHead>
              <TableHead>Modified (UTC)</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedRows.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-8 text-center text-xs text-[#595959]">
                  {loadingObjects ? 'Loading objects...' : 'No objects in this prefix.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedRows.rows.map((row) =>
                row.kind === 'prefix' ? (
                  <TableRow key={`p-${row.fullPrefix}`}>
                    <TableCell colSpan={4}>
                      <button
                        type="button"
                        onClick={() => navigatePrefix(row.fullPrefix)}
                        className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                      >
                        <Folder className="h-3.5 w-3.5 text-[#595959]" />
                        <span>{row.name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                      </button>
                    </TableCell>
                  </TableRow>
                ) : (
                  <TableRow key={`o-${row.obj.key}`}>
                    <TableCell className="font-mono-gamja text-xs">{row.name}</TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {byteText(row.obj.size)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                      {formatUnixUtc(row.obj.modified_unix_seconds)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        {row.obj.version && (
                          <a
                            href={`/console/api/user/objects/download?${new URLSearchParams({
                              share: selectedBucket,
                              path: row.obj.key,
                              version: row.obj.version,
                            }).toString()}`}
                            download
                            aria-label={`Download ${row.obj.key}`}
                            className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[#595959] transition-gamja-fast hover:bg-[#f3f3f3] hover:text-[#161616]"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        )}
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                          onClick={() => {
                            setCopyTarget(row.obj);
                            setCopyDestBucket(selectedBucket);
                            setCopyDestKey(`${row.obj.key}.copy`);
                          }}
                          aria-label={`Copy ${row.obj.key}`}
                          title={t('user.copy', undefined, locale)}
                        >
                          <Files className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                          onClick={() => {
                            setPresignTarget(row.obj);
                            setPresignMethod('GET');
                            setPresignTtlSecs('3600');
                            setPresignResult(null);
                          }}
                          aria-label={`Presign ${row.obj.key}`}
                          title={t('user.presign', undefined, locale)}
                        >
                          <Link2 className="h-3.5 w-3.5" />
                        </Button>
                        {row.obj.can_delete && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                            onClick={() => setDeleteObjTarget(row.obj)}
                            aria-label={`Delete ${row.obj.key}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ),
              )
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={allRows.length}
          page={pagedRows.window.page}
          pageSize={objectPageSize}
          onPageChange={setObjectPage}
          onPageSizeChange={setObjectPageSize}
          ariaLabel="Objects pagination"
        />
      </Card>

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

      {pendingUploads.length > 0 && (
        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle>Unfinished Uploads</CardTitle>
          </CardHeader>
          <input
            ref={resumeInputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = '';
              if (file && resumeSessionTarget) {
                void performUpload(file, resumeSessionTarget);
              }
            }}
          />
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Destination</TableHead>
                <TableHead>Size</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pendingUploads.map((sess) => (
                <TableRow key={sess.id}>
                  <TableCell className="font-mono-gamja text-xs">{sess.path}</TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(sess.source.size)}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="inline-flex items-center gap-1">
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          setResumeSessionTarget(sess);
                          resumeInputRef.current?.click();
                        }}
                      >
                        Resume
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                        onClick={() => void handleDiscardUpload(sess)}
                        aria-label={`Discard upload ${sess.path}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}

      {s3Endpoint && (
        <Card>
          <CardHeader>
            <CardTitle>S3 CLI Connection</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                const cmd = `aws --endpoint-url '${s3Endpoint}' s3 ls 's3://${selectedBucket}/'`;
                void navigator.clipboard.writeText(cmd).then(() => toast('Copied AWS CLI command.'));
              }}
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616]">
              {`aws --endpoint-url '${s3Endpoint}' s3 ls 's3://${selectedBucket}/'`}
            </pre>
          </CardContent>
        </Card>
      )}

      <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_folder', undefined, locale)}</DialogTitle>
            <DialogDescription>Create a folder under {prefix || '/'}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateFolder} className="space-y-3">
            <Input
              value={folderName}
              onChange={(e) => setFolderName(e.target.value)}
              placeholder="folder-name"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => setMkdirOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={bucketBusy || !folderName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteObjTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteObjTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete object</AlertDialogTitle>
            <AlertDialogDescription>
              Permanently delete {deleteObjTarget?.key}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteObject()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog
        open={Boolean(copyTarget)}
        onOpenChange={(open) => {
          if (!open) setCopyTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.copy', undefined, locale)}</DialogTitle>
            <DialogDescription>Copy {copyTarget?.key} to another key or bucket.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCopyObject} className="space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Destination Bucket</label>
              <Select value={copyDestBucket} onValueChange={setCopyDestBucket}>
                <SelectTrigger aria-label="Destination bucket">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {buckets.map((b) => (
                    <SelectItem key={b} value={b}>
                      {b}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Destination Key</label>
              <Input
                value={copyDestKey}
                onChange={(e) => setCopyDestKey(e.target.value)}
                className="font-mono-gamja text-xs"
                required
              />
            </div>
            <DialogFooter>
              <Button variant="secondary" onClick={() => setCopyTarget(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={bucketBusy || !copyDestKey.trim()}>
                {t('user.copy', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(presignTarget)}
        onOpenChange={(open) => {
          if (!open) {
            setPresignTarget(null);
            setPresignResult(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.presign', undefined, locale)}</DialogTitle>
            <DialogDescription>{presignTarget?.key}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handlePresignObject} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Method</label>
                <Select
                  value={presignMethod}
                  onValueChange={(v) => setPresignMethod(v === 'PUT' ? 'PUT' : 'GET')}
                >
                  <SelectTrigger aria-label="Presign HTTP method">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="GET">GET (Download)</SelectItem>
                    <SelectItem value="PUT">PUT (Upload)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">TTL (seconds)</label>
                <Input
                  type="number"
                  min={60}
                  max={604800}
                  value={presignTtlSecs}
                  onChange={(e) => setPresignTtlSecs(e.target.value)}
                  className="font-mono-gamja tabular-nums"
                />
              </div>
            </div>

            {presignResult && (
              <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[#595959]">
                    {presignResult.method} URL
                  </span>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void navigator.clipboard
                        .writeText(presignResult.url)
                        .then(() => toast('Presigned URL copied.', 'success'))
                    }
                  >
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy URL</span>
                  </Button>
                </div>
                <pre className="max-h-28 overflow-auto break-all whitespace-pre-wrap font-mono-gamja text-[11px] text-[#161616]">
                  {presignResult.url}
                </pre>
              </div>
            )}

            <DialogFooter>
              <Button variant="secondary" onClick={() => setPresignTarget(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={presignBusy}>
                {presignBusy ? 'Generating...' : 'Generate URL'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
