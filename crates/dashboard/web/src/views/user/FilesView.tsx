import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
import { FileActionDialogs } from '@/components/user/files/FileActionDialogs';
import { ShareDirectoryPanel } from '@/components/user/files/ShareDirectoryPanel';
import { ShareListPanel } from '@/components/user/files/ShareListPanel';
import { ShareMountCards } from '@/components/user/files/ShareMountCards';
import { ApiError, containerCommand, getShares, getUserUsage, listFiles, uploadFile } from '@/lib/api';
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
