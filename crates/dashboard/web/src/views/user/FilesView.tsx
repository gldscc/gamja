import * as React from 'react';
import {
  ChevronRight,
  Copy,
  Download,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import { Switch } from '@/components/ui/switch';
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
  createDavCredentials,
  getShares,
  getUserUsage,
  listFiles,
  mkdir,
  renameUserFile,
  storageCommand,
  uploadFile,
} from '@/lib/api';
import { byteText, formatUsageBytes } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  ContainerRecord,
  DavCredentialsResponse,
  FileEntry,
  FileListResponse,
  Locale,
  ShareInfo,
  UserUsageResponse,
} from '@/lib/types';
import { resumableUpload, SourceMismatchError } from '@/lib/upload';

export interface FilesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedShareId: string | null;
  onSelectShareId: (shareId: string | null) => void;
  onSharesLoaded?: (shares: ShareInfo[]) => void;
}

function formatUnixUtc(seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return '-';
  return new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

export function FilesView({
  csrfToken,
  locale,
  selectedShareId,
  onSelectShareId,
  onSharesLoaded,
}: FilesViewProps) {
  const { toast } = useToast();

  // Shares list state
  const [shares, setShares] = React.useState<ShareInfo[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateShare, setCanCreateShare] = React.useState(false);
  const [davEndpoint, setDavEndpoint] = React.useState<string | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [shareFilter, setShareFilter] = React.useState('');
  const [sharePage, setSharePage] = React.useState(1);
  const [sharePageSize, setSharePageSize] = React.useState(10);
  const [loadingShares, setLoadingShares] = React.useState(true);

  // Create / delete share modal
  const [createShareOpen, setCreateShareOpen] = React.useState(false);
  const [newShareName, setNewShareName] = React.useState('');
  const [newShareUid, setNewShareUid] = React.useState('1000');
  const [newShareGid, setNewShareGid] = React.useState('1000');
  const [newShareMode, setNewShareMode] = React.useState('0775');
  const [newShareReadOnly, setNewShareReadOnly] = React.useState(false);
  const [shareBusy, setShareBusy] = React.useState(false);
  const [shareError, setShareError] = React.useState('');
  const [deleteShareTarget, setDeleteShareTarget] = React.useState<ContainerRecord | null>(null);

  // Directory browser state
  const [dirPath, setDirPath] = React.useState('');
  const [pathInput, setPathInput] = React.useState('');
  const [fileList, setFileList] = React.useState<FileListResponse | null>(null);
  const [entryPage, setEntryPage] = React.useState(1);
  const [entryPageSize, setEntryPageSize] = React.useState(10);
  const [loadingEntries, setLoadingEntries] = React.useState(false);

  // Mkdir / upload / rename / delete entry / WebDAV creds
  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [folderName, setFolderName] = React.useState('');
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const [renameTarget, setRenameTarget] = React.useState<FileEntry | null>(null);
  const [renameValue, setRenameValue] = React.useState('');
  const [deleteEntryTarget, setDeleteEntryTarget] = React.useState<FileEntry | null>(null);
  const [davCreds, setDavCreds] = React.useState<DavCredentialsResponse | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const uploadAbortRef = React.useRef<AbortController | null>(null);

  const loadShares = React.useCallback(async () => {
    setLoadingShares(true);
    try {
      const [res, usageRes] = await Promise.all([
        getShares(),
        getUserUsage().catch(() => null),
      ]);
      setShares(res.shares ?? []);
      setDavEndpoint(res.dav_endpoint ?? null);
      setUsage(usageRes);
      onSharesLoaded?.(res.shares ?? []);

      try {
        const contRes = (await containerCommand(
          { operation: 'list', kind: 'share', name: '' },
          csrfToken,
        )) as { containers?: ContainerRecord[]; can_create?: boolean };
        setContainers(contRes.containers ?? []);
        setCanCreateShare(contRes.can_create === true);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          setContainers([]);
          setCanCreateShare(false);
        }
      }
    } catch {
      toast('Failed to load file shares.', 'error');
    } finally {
      setLoadingShares(false);
    }
  }, [csrfToken, onSharesLoaded, toast]);

  const loadDirectory = React.useCallback(
    async (shareId: string, path: string) => {
      setLoadingEntries(true);
      try {
        const res = await listFiles(
          { share: shareId, path, after: null, limit: 200 },
          { csrf: csrfToken },
        );
        setFileList(res);
        setEntryPage(1);
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          toast('Access denied for share.', 'error');
        } else {
          toast('Failed to list directory.', 'error');
        }
        setFileList(null);
      } finally {
        setLoadingEntries(false);
      }
    },
    [csrfToken, toast],
  );

  React.useEffect(() => {
    void loadShares();
  }, [loadShares]);

  React.useEffect(() => {
    if (selectedShareId) {
      setDirPath('');
      setPathInput('');
      void loadDirectory(selectedShareId, '');
    } else {
      setFileList(null);
    }
  }, [selectedShareId, loadDirectory]);

  async function handleCreateShare(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newShareName.trim();
    if (!trimmed || shareBusy) return;
    setShareBusy(true);
    setShareError('');
    try {
      await containerCommand(
        {
          operation: 'create',
          kind: 'share',
          name: trimmed,
          uid: Number(newShareUid) || 1000,
          gid: Number(newShareGid) || 1000,
          mode: parseInt(newShareMode, 8) || 0o775,
          read_only: newShareReadOnly,
        },
        csrfToken,
      );
      setCreateShareOpen(false);
      setNewShareName('');
      toast(`File share ${trimmed} created.`, 'success');
      await loadShares();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setShareError('Share already exists.');
      } else {
        setShareError('Check share name and POSIX parameters.');
      }
    } finally {
      setShareBusy(false);
    }
  }

  async function handleDeleteShare() {
    if (!deleteShareTarget || shareBusy) return;
    setShareBusy(true);
    try {
      await containerCommand(
        {
          operation: 'delete',
          kind: 'share',
          name: deleteShareTarget.name,
          revision: deleteShareTarget.revision,
        },
        csrfToken,
      );
      toast(`Deleted share ${deleteShareTarget.name}.`, 'success');
      setDeleteShareTarget(null);
      await loadShares();
    } catch {
      toast('Share must be empty before deleting.', 'error');
    } finally {
      setShareBusy(false);
    }
  }

  async function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedShareId || !folderName.trim() || shareBusy) return;
    const clean = folderName.trim().replace(/^\/+|\/+$/g, '');
    if (!clean || clean.includes('/')) {
      toast('Enter a single folder name.', 'error');
      return;
    }
    const targetPath = dirPath ? `${dirPath}/${clean}` : clean;
    setShareBusy(true);
    try {
      await mkdir(selectedShareId, targetPath, csrfToken, 'files');
      setMkdirOpen(false);
      setFolderName('');
      toast('Folder created.', 'success');
      await loadDirectory(selectedShareId, dirPath);
    } catch {
      toast('Failed to create folder.', 'error');
    } finally {
      setShareBusy(false);
    }
  }

  async function handleUploadFile(file: File) {
    if (!selectedShareId) return;
    const maxBytes = fileList?.max_upload_bytes ?? 0;
    if (maxBytes > 0 && file.size > maxBytes) {
      toast(`${file.name} exceeds limit (${byteText(maxBytes)}).`, 'error');
      return;
    }
    const targetPath = dirPath ? `${dirPath}/${file.name}` : file.name;
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploadProgress(0);
    setUploadStatusText(`Uploading ${file.name}`);

    try {
      if (fileList?.resumable && file.size > 8 * 1024 * 1024) {
        await resumableUpload(
          { csrf: csrfToken, kind: 'files', share: selectedShareId, path: targetPath },
          file,
          {
            signal: controller.signal,
            onProgress: (ratio, text) => {
              setUploadProgress(Math.round(ratio * 100));
              setUploadStatusText(text);
            },
          },
        );
      } else {
        await uploadFile(selectedShareId, targetPath, file, csrfToken, {
          kind: 'files',
          signal: controller.signal,
          onProgress: (ratio) => {
            setUploadProgress(Math.round(ratio * 100));
            setUploadStatusText(`Uploading ${file.name}`);
          },
        });
      }
      toast(`${file.name} uploaded.`, 'success');
      await loadDirectory(selectedShareId, dirPath);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        toast('Upload canceled.', 'warning');
      } else if (err instanceof SourceMismatchError) {
        toast(err.message, 'error');
      } else {
        toast(`Failed to upload ${file.name}.`, 'error');
      }
    } finally {
      uploadAbortRef.current = null;
      setUploadProgress(null);
      setUploadStatusText('');
    }
  }

  async function handleDeleteEntry() {
    if (!selectedShareId || !deleteEntryTarget || shareBusy) return;
    const entryPath = dirPath ? `${dirPath}/${deleteEntryTarget.name}` : deleteEntryTarget.name;
    setShareBusy(true);
    try {
      await storageCommand(
        {
          operation: 'delete',
          share: selectedShareId,
          path: entryPath,
          version: deleteEntryTarget.version,
        },
        csrfToken,
        'files',
      );
      toast(`Deleted ${deleteEntryTarget.name}.`, 'success');
      setDeleteEntryTarget(null);
      await loadDirectory(selectedShareId, dirPath);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast('Directory is not empty or item changed.', 'error');
      } else {
        toast('Failed to delete entry.', 'error');
      }
    } finally {
      setShareBusy(false);
    }
  }

  async function handleIssueDavCredentials() {
    try {
      const creds = await createDavCredentials(csrfToken);
      setDavCreds(creds);
    } catch {
      toast('Failed to generate WebDAV credentials.', 'error');
    }
  }

  async function handleRenameEntry(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedShareId || !renameTarget || !renameValue.trim() || shareBusy) return;
    const oldPath = dirPath ? `${dirPath}/${renameTarget.name}` : renameTarget.name;
    const rawTarget = renameValue.trim().replace(/^\/+/, '');
    const newPath = rawTarget.includes('/')
      ? rawTarget
      : dirPath
        ? `${dirPath}/${rawTarget}`
        : rawTarget;
    if (newPath === oldPath) {
      setRenameTarget(null);
      return;
    }
    setShareBusy(true);
    try {
      await renameUserFile(
        {
          share: selectedShareId,
          path: oldPath,
          target: newPath,
          version: renameTarget.version,
        },
        csrfToken,
      );
      toast(`Renamed ${renameTarget.name} to ${rawTarget}.`, 'success');
      setRenameTarget(null);
      await loadDirectory(selectedShareId, dirPath);
    } catch (err) {
      toast(err instanceof ApiError ? `Rename failed (${err.status}).` : 'Rename failed.', 'error');
    } finally {
      setShareBusy(false);
    }
  }

  function navigatePath(nextPath: string) {
    if (!selectedShareId) return;
    const clean = nextPath.replace(/^\/+|\/+$/g, '');
    setDirPath(clean);
    setPathInput(clean);
    void loadDirectory(selectedShareId, clean);
  }

  // Shares list view
  if (!selectedShareId) {
    const filtered = shares.filter((s) =>
      `${s.name ?? ''} ${s.host ?? ''}`.toLowerCase().includes(shareFilter.trim().toLowerCase()),
    );
    const paged = paginateSlice(filtered, sharePage, sharePageSize);

    return (
      <div className="space-y-4">
        <Card className="overflow-hidden">
          <CardHeader className="flex-wrap">
            <CardTitle>{t('user.shares', undefined, locale)}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
                <Input
                  value={shareFilter}
                  onChange={(e) => {
                    setShareFilter(e.target.value);
                    setSharePage(1);
                  }}
                  placeholder={t('filter.search', undefined, locale)}
                  aria-label="Filter file shares"
                  className="pl-8 text-xs"
                />
              </div>
              {canCreateShare && (
                <Button variant="primary" size="sm" onClick={() => setCreateShareOpen(true)}>
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t('user.new_share', undefined, locale)}</span>
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadShares()}
                disabled={loadingShares}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t('nav.refresh', undefined, locale)}</span>
              </Button>
            </div>
          </CardHeader>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Share</TableHead>
                <TableHead>NFSv4 Endpoint</TableHead>
                <TableHead>Mode</TableHead>
                <TableHead>Usage</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                    {loadingShares ? 'Loading shares...' : 'No file shares available.'}
                  </TableCell>
                </TableRow>
              ) : (
                paged.rows.map((share) => {
                  const rec = containers.find(
                    (c) => c.kind === 'share' && (c.id === share.id || c.name === share.name),
                  );
                  const sp = usage?.spaces.find(
                    (u) => u.kind === 'share' && (u.id === share.id || u.name === share.name),
                  );
                  return (
                    <TableRow key={share.id}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => onSelectShareId(share.id)}
                          className="inline-flex items-center gap-2 text-xs font-medium text-[#161616] hover:underline"
                        >
                          <FolderOpen className="h-3.5 w-3.5 text-[#595959]" />
                          <span>{share.name}</span>
                          <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                        </button>
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs text-[#595959]">
                        {share.host}:{share.port}
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex rounded-full border border-[#e7e7e7] bg-[#fafafa] px-2 py-0.5 text-[11px] font-medium text-[#161616]">
                          {share.read_only ? 'Read-only' : 'Read/Write'}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums">
                        {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                      </TableCell>
                      <TableCell className="text-right">
                        {rec?.can_delete && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                            onClick={() => setDeleteShareTarget(rec)}
                            aria-label={`Delete share ${share.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>

          <PaginationBar
            total={filtered.length}
            page={paged.window.page}
            pageSize={sharePageSize}
            onPageChange={setSharePage}
            onPageSizeChange={setSharePageSize}
            ariaLabel="File shares pagination"
          />
        </Card>

        <Dialog open={createShareOpen} onOpenChange={setCreateShareOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('user.new_share', undefined, locale)}</DialogTitle>
              <DialogDescription>Configure NFSv4 / WebDAV share settings.</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreateShare} className="space-y-3">
              <div className="space-y-1">
                <label className="text-xs font-medium text-[#161616]">Name</label>
                <Input
                  value={newShareName}
                  onChange={(e) => setNewShareName(e.target.value)}
                  placeholder="team-files"
                  minLength={3}
                  maxLength={63}
                  required
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div className="space-y-1">
                  <label className="text-xs font-medium text-[#161616]">UID</label>
                  <Input
                    type="number"
                    value={newShareUid}
                    onChange={(e) => setNewShareUid(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-[#161616]">GID</label>
                  <Input
                    type="number"
                    value={newShareGid}
                    onChange={(e) => setNewShareGid(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-[#161616]">Mode</label>
                  <Input
                    value={newShareMode}
                    onChange={(e) => setNewShareMode(e.target.value)}
                    className="font-mono-gamja"
                  />
                </div>
              </div>
              <div className="flex items-center justify-between rounded-lg border border-[#efefef] px-3 py-2">
                <span className="text-xs font-medium text-[#161616]">Read-only</span>
                <Switch checked={newShareReadOnly} onCheckedChange={setNewShareReadOnly} />
              </div>
              {shareError && (
                <div className="rounded-md border border-[#fecaca] bg-[#fef2f2] px-3 py-2 text-xs text-[#991b1b]">
                  {shareError}
                </div>
              )}
              <DialogFooter>
                <Button variant="secondary" onClick={() => setCreateShareOpen(false)}>
                  {t('op.cancel', undefined, locale)}
                </Button>
                <Button type="submit" variant="primary" disabled={shareBusy || !newShareName.trim()}>
                  {t('user.create', undefined, locale)}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        <AlertDialog
          open={Boolean(deleteShareTarget)}
          onOpenChange={(open) => {
            if (!open) setDeleteShareTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete file share</AlertDialogTitle>
              <AlertDialogDescription>
                Delete empty share {deleteShareTarget?.name}?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
              <AlertDialogAction variant="danger" onClick={() => void handleDeleteShare()}>
                {t('user.delete', undefined, locale)}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    );
  }

  // Directory view
  const share = shares.find((s) => s.id === selectedShareId) ?? {
    id: selectedShareId,
    name: selectedShareId,
    host: 'localhost',
    port: 2049,
    read_only: false,
  };
  const entries = fileList?.entries ?? [];
  const pagedEntries = paginateSlice(entries, entryPage, entryPageSize);
  const pathParts = dirPath.split('/').filter(Boolean);

  const nfsHost =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const mountCmd = `sudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${
    share.read_only ? ',ro' : ''
  } '${nfsHost}:${share.export_path || '/'}' '/mnt/${share.id}'`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectShareId(null)}>
            {t('user.shares', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <button
            type="button"
            onClick={() => navigatePath('')}
            className="rounded px-1.5 py-0.5 font-semibold text-[#161616] hover:bg-[#f3f3f3]"
          >
            {share.name}
          </button>
          {pathParts.map((part, idx) => {
            const subPath = pathParts.slice(0, idx + 1).join('/');
            return (
              <React.Fragment key={subPath}>
                <span className="text-[#595959]">/</span>
                <button
                  type="button"
                  onClick={() => navigatePath(subPath)}
                  className="rounded px-1.5 py-0.5 font-mono-gamja text-[#161616] hover:bg-[#f3f3f3]"
                >
                  {part}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {fileList?.can_mkdir && (
            <Button variant="secondary" size="sm" onClick={() => setMkdirOpen(true)}>
              <FolderPlus className="h-3.5 w-3.5" />
              <span>{t('user.new_folder', undefined, locale)}</span>
            </Button>
          )}
          {fileList?.can_upload && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void handleUploadFile(file);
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
            onClick={() => void loadDirectory(selectedShareId, dirPath)}
            disabled={loadingEntries}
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
          <CardTitle>{t('user.files', undefined, locale)}</CardTitle>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              navigatePath(pathInput);
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              placeholder="Directory path..."
              aria-label="Directory path"
              className="w-56 font-mono-gamja text-xs"
            />
            <Button type="submit" variant="secondary" size="sm">
              Open
            </Button>
          </form>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Size</TableHead>
              <TableHead>Modified (UTC)</TableHead>
              <TableHead>Mode / UID / GID</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedEntries.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                  {loadingEntries ? 'Loading directory...' : 'This directory is empty.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedEntries.rows.map((entry) => {
                const fullPath = dirPath ? `${dirPath}/${entry.name}` : entry.name;
                return (
                  <TableRow key={entry.name}>
                    <TableCell>
                      {entry.kind === 'directory' ? (
                        <button
                          type="button"
                          onClick={() => navigatePath(fullPath)}
                          className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                        >
                          <Folder className="h-3.5 w-3.5 text-[#595959]" />
                          <span>{entry.name}/</span>
                          <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-2 font-mono-gamja text-xs text-[#161616]">
                          <FileText className="h-3.5 w-3.5 text-[#595959]" />
                          <span>{entry.name}</span>
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {entry.kind === 'directory' ? '-' : byteText(entry.size)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                      {formatUnixUtc(entry.modified_unix_seconds)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                      {(entry.mode & 0o7777).toString(8)} / {entry.uid} / {entry.gid}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        {entry.kind === 'file' && entry.version && (
                          <a
                            href={`/console/api/user/files/download?${new URLSearchParams({
                              share: selectedShareId,
                              path: fullPath,
                              version: entry.version,
                            }).toString()}`}
                            download
                            aria-label={`Download ${entry.name}`}
                            className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[#595959] transition-gamja-fast hover:bg-[#f3f3f3] hover:text-[#161616]"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        )}
                        {!fileList?.read_only && (entry.can_move ?? entry.can_delete) && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                            onClick={() => {
                              setRenameTarget(entry);
                              setRenameValue(entry.name);
                            }}
                            aria-label={`Rename ${entry.name}`}
                            title={t('user.rename', undefined, locale)}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                        )}
                        {entry.can_delete && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                            onClick={() => setDeleteEntryTarget(entry)}
                            aria-label={`Delete ${entry.name}`}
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
          total={entries.length}
          page={pagedEntries.window.page}
          pageSize={entryPageSize}
          onPageChange={setEntryPage}
          onPageSizeChange={setEntryPageSize}
          ariaLabel="Files pagination"
        />
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>NFSv4.0 Mount</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                void navigator.clipboard.writeText(mountCmd).then(() => toast('Mount command copied.'))
              }
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616]">
              {mountCmd}
            </pre>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>WebDAV Mount</CardTitle>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  const baseUrl = davEndpoint
                    ? `${davEndpoint}${encodeURIComponent(share.id)}/`
                    : `${window.location.origin}/dav/${encodeURIComponent(share.id)}/`;
                  const cmd = `sudo mount -t davfs '${baseUrl}' '/mnt/${share.id}'`;
                  void navigator.clipboard
                    .writeText(cmd)
                    .then(() => toast('WebDAV mount snippet copied.', 'success'));
                }}
              >
                <Copy className="h-3.5 w-3.5" />
                <span>Copy Mount</span>
              </Button>
              <Button variant="secondary" size="sm" onClick={() => void handleIssueDavCredentials()}>
                <KeyRound className="h-3.5 w-3.5" />
                <span>Issue Password</span>
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-2">
            <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616]">
              {davEndpoint
                ? `${davEndpoint}${encodeURIComponent(share.id)}/`
                : `${typeof window !== 'undefined' ? window.location.origin : ''}/dav/${encodeURIComponent(share.id)}/`}
            </pre>
            {davCreds && (
              <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs">
                <div className="font-mono-gamja">User: {davCreds.username}</div>
                <div className="mt-1 flex items-center justify-between gap-2 font-mono-gamja">
                  <span className="truncate">Pass: {davCreds.password}</span>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void navigator.clipboard
                        .writeText(davCreds.password)
                        .then(() => toast('Password copied.'))
                    }
                  >
                    Copy
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(open) => {
          if (!open) setRenameTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.rename', undefined, locale)}</DialogTitle>
            <DialogDescription>Enter a new name or relative path for {renameTarget?.name}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleRenameEntry} className="space-y-3">
            <Input
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              className="font-mono-gamja text-xs"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => setRenameTarget(null)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={shareBusy || !renameValue.trim()}>
                {t('user.rename', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_folder', undefined, locale)}</DialogTitle>
            <DialogDescription>Create a folder in {dirPath || '/'}.</DialogDescription>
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
              <Button type="submit" variant="primary" disabled={shareBusy || !folderName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteEntryTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteEntryTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete item</AlertDialogTitle>
            <AlertDialogDescription>
              Permanently delete {deleteEntryTarget?.name}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteEntry()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
