import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { FileActionDialogs } from '@/components/user/files/FileActionDialogs';
import { ShareDirectoryPanel } from '@/components/user/files/ShareDirectoryPanel';
import { ShareListPanel } from '@/components/user/files/ShareListPanel';
import { ShareMountCards } from '@/components/user/files/ShareMountCards';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  containerCommand,
  getShares,
  getUserUsage,
  listFiles,
  settle,
  toError,
  uploadFile,
} from '@/lib/api';
import { byteText } from '@/lib/format';
import type {
  ContainerRecord,
  FileEntry,
  FileListResponse,
  Locale,
  ShareInfo,
  UserUsageResponse,
} from '@/lib/types';
import { resumableUpload, SourceMismatchError } from '@/lib/upload';
import { t } from '@/lib/i18n';

export interface FilesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedShareId: string | null;
  onSelectShareId: (shareId: string | null) => void;
  onSharesLoaded?: (shares: ShareInfo[]) => void;
}

export function FilesView({
  csrfToken,
  locale,
  selectedShareId,
  onSelectShareId,
  onSharesLoaded,
}: FilesViewProps) {
  const { toast } = useToast();

  const [shares, setShares] = React.useState<ShareInfo[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateShare, setCanCreateShare] = React.useState(false);
  const [davEndpoint, setDavEndpoint] = React.useState<string | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [loadingShares, setLoadingShares] = React.useState(true);
  const [sharesError, setSharesError] = React.useState<Error | null>(null);
  const [sharesUpdatedAt, setSharesUpdatedAt] = React.useState<number | null>(null);
  const [usageError, setUsageError] = React.useState<Error | null>(null);

  const [dirPath, setDirPath] = React.useState('');
  const [pathInput, setPathInput] = React.useState('');
  const [fileList, setFileList] = React.useState<FileListResponse | null>(null);
  const [entryPage, setEntryPage] = React.useState(1);
  const [loadingEntries, setLoadingEntries] = React.useState(false);

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [uploadProgress, setUploadProgress] = React.useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = React.useState('');
  const [renameTarget, setRenameTarget] = React.useState<FileEntry | null>(null);
  const [deleteEntryTarget, setDeleteEntryTarget] = React.useState<FileEntry | null>(null);

  const uploadAbortRef = React.useRef<AbortController | null>(null);
  const sharesReq = useLatestRequest();
  const dirReq = useLatestRequest();

  const loadShares = React.useCallback(async () => {
    const token = sharesReq.begin();
    setLoadingShares(true);
    try {
      const [res, usageRes] = await Promise.all([getShares(), settle(getUserUsage())]);
      if (!sharesReq.isCurrent(token)) return;
      setShares(res.shares ?? []);
      setSharesError(null);
      setSharesUpdatedAt(Date.now());
      setDavEndpoint(res.dav_endpoint ?? null);
      if (usageRes.ok) setUsage(usageRes.value);
      setUsageError(usageRes.ok ? null : usageRes.error);
      onSharesLoaded?.(res.shares ?? []);

      try {
        const contRes = (await containerCommand(
          { operation: 'list', kind: 'share', name: '' },
          csrfToken,
        )) as { containers?: ContainerRecord[]; can_create?: boolean };
        if (!sharesReq.isCurrent(token)) return;
        setContainers(contRes.containers ?? []);
        setCanCreateShare(contRes.can_create === true);
      } catch (err) {
        if (!sharesReq.isCurrent(token)) return;
        if (err instanceof ApiError && err.status === 404) {
          setContainers([]);
          setCanCreateShare(false);
        }
      }
    } catch (err) {
      if (!sharesReq.isCurrent(token)) return;
      setSharesError(toError(err));
    } finally {
      if (sharesReq.isCurrent(token)) {
        setLoadingShares(false);
      }
    }
  }, [sharesReq, csrfToken, onSharesLoaded]);

  const loadDirectory = React.useCallback(
    async (shareId: string, path: string) => {
      setLoadingEntries(true);
      await dirReq.run(
        () => listFiles({ share: shareId, path, after: null, limit: 200 }, { csrf: csrfToken }),
        (res) => {
          setFileList(res);
          setEntryPage(1);
        },
        (err) => {
          if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
            toast(t('files.access_denied', undefined, locale), 'error');
          } else {
            toast(t('files.list_failed', undefined, locale), 'error');
          }
          setFileList(null);
        },
        () => setLoadingEntries(false),
      );
    },
    [csrfToken, dirReq, toast, locale],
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
      dirReq.invalidate();
      setLoadingEntries(false);
      setFileList(null);
    }
  }, [selectedShareId, loadDirectory, dirReq]);

  async function handleUploadFile(file: File) {
    if (!selectedShareId) return;
    const maxBytes = fileList?.max_upload_bytes ?? 0;
    if (maxBytes > 0 && file.size > maxBytes) {
      toast(t('files.upload_too_large', { name: file.name, max: byteText(maxBytes) }, locale), 'error');
      return;
    }
    const targetPath = dirPath ? `${dirPath}/${file.name}` : file.name;
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploadProgress(0);
    setUploadStatusText(t('user.upload_uploading', { name: file.name }, locale));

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
            setUploadStatusText(t('user.upload_uploading', { name: file.name }, locale));
          },
        });
      }
      toast(t('user.upload_done', { name: file.name }, locale), 'success');
      await loadDirectory(selectedShareId, dirPath);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        toast(t('files.upload_canceled', undefined, locale), 'warning');
      } else if (err instanceof SourceMismatchError) {
        toast(err.message, 'error');
      } else {
        toast(t('files.upload_failed', { name: file.name }, locale), 'error');
      }
    } finally {
      uploadAbortRef.current = null;
      setUploadProgress(null);
      setUploadStatusText('');
    }
  }

  function navigatePath(nextPath: string) {
    if (!selectedShareId) return;
    const clean = nextPath.replace(/^\/+|\/+$/g, '');
    setDirPath(clean);
    setPathInput(clean);
    void loadDirectory(selectedShareId, clean);
  }

  if (!selectedShareId) {
    return (
      <div className="space-y-4">
        <ShareListPanel
          shares={shares}
          containers={containers}
          canCreateShare={canCreateShare}
          usage={usage}
          loadingShares={loadingShares}
          sharesError={sharesError}
          sharesUpdatedAt={sharesUpdatedAt}
          usageError={usageError}
          csrfToken={csrfToken}
          locale={locale}
          onSelectShareId={onSelectShareId}
          onRefresh={loadShares}
        />
      </div>
    );
  }

  const share = shares.find((s) => s.id === selectedShareId) ?? {
    id: selectedShareId,
    name: selectedShareId,
    host: 'localhost',
    port: 2049,
    read_only: false,
  };

  return (
    <div className="space-y-4">
      <ShareDirectoryPanel
        share={share}
        selectedShareId={selectedShareId}
        dirPath={dirPath}
        pathInput={pathInput}
        onPathInputChange={setPathInput}
        onNavigatePath={navigatePath}
        fileList={fileList}
        loadingEntries={loadingEntries}
        entryPage={entryPage}
        onEntryPageChange={setEntryPage}
        uploadProgress={uploadProgress}
        uploadStatusText={uploadStatusText}
        onUploadFile={handleUploadFile}
        onCancelUpload={() => uploadAbortRef.current?.abort()}
        locale={locale}
        onBackToShares={() => onSelectShareId(null)}
        onOpenMkdir={() => setMkdirOpen(true)}
        onRefresh={() => loadDirectory(selectedShareId, dirPath)}
        onRenameEntry={setRenameTarget}
        onDeleteEntry={setDeleteEntryTarget}
      />

      <ShareMountCards share={share} davEndpoint={davEndpoint} csrfToken={csrfToken} />

      <FileActionDialogs
        selectedShareId={selectedShareId}
        dirPath={dirPath}
        csrfToken={csrfToken}
        locale={locale}
        mkdirOpen={mkdirOpen}
        onMkdirOpenChange={setMkdirOpen}
        renameTarget={renameTarget}
        onRenameTargetChange={setRenameTarget}
        deleteEntryTarget={deleteEntryTarget}
        onDeleteEntryTargetChange={setDeleteEntryTarget}
        onReloadDirectory={() => loadDirectory(selectedShareId, dirPath)}
      />
    </div>
  );
}
