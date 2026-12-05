import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { ArrowLeft, ChevronRight, Download, FileText, Folder, FolderOpen, FolderPlus, Pencil, RefreshCw, Trash2, Upload } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText, formatUnixUtc } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { FileEntry, FileListResponse, Locale, ShareInfo } from '@/lib/types';

export interface ShareDirectoryPanelProps {
  share: ShareInfo;
  selectedShareId: string;
  dirPath: string;
  pathInput: string;
  onPathInputChange: (val: string) => void;
  onNavigatePath: (nextPath: string) => void;
  fileList: FileListResponse | null;
  loadingEntries: boolean;
  entryPage: number;
  onEntryPageChange: (page: number) => void;
  uploadProgress: number | null;
  uploadStatusText: string;
  onUploadFile: (file: File) => Promise<void>;
  onCancelUpload: () => void;
  locale: Locale;
  onBackToShares: () => void;
  onOpenMkdir: () => void;
  onRefresh: () => Promise<void>;
  onRenameEntry: (entry: FileEntry) => void;
  onDeleteEntry: (entry: FileEntry) => void;
}

export function ShareDirectoryPanel({
  share,
  selectedShareId,
  dirPath,
  pathInput,
  onPathInputChange,
  onNavigatePath,
  fileList,
  loadingEntries,
  entryPage,
  onEntryPageChange,
  uploadProgress,
  uploadStatusText,
  onUploadFile,
  onCancelUpload,
  locale,
  onBackToShares,
  onOpenMkdir,
  onRefresh,
  onRenameEntry,
  onDeleteEntry,
}: ShareDirectoryPanelProps) {
  const [entryPageSize, setEntryPageSize] = React.useState(10);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const entries = fileList?.entries ?? [];
  const pagedEntries = paginateSlice(entries, entryPage, entryPageSize);
  const pathParts = dirPath.split('/').filter(Boolean);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={onBackToShares} icon={ArrowLeft}>
            {t('user.shares', undefined, locale)}
          </Button>
          <span className="text-muted">/</span>
          <button
            type="button"
            onClick={() => onNavigatePath('')}
            className="rounded px-1.5 py-0.5 font-semibold text-ink hover:bg-soft"
          >
            {share.name}
          </button>
          {pathParts.map((part, idx) => {
            const subPath = pathParts.slice(0, idx + 1).join('/');
            return (
              <React.Fragment key={subPath}>
                <span className="text-muted">/</span>
                <button
                  type="button"
                  onClick={() => onNavigatePath(subPath)}
                  className="rounded px-1.5 py-0.5 font-code text-ink hover:bg-soft"
                >
                  {part}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {fileList?.can_mkdir && (
            <Button variant="secondary" size="sm" onClick={onOpenMkdir} icon={FolderPlus}>
              {t('user.new_folder', undefined, locale)}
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
                  if (file) void onUploadFile(file);
                }}
              />
              <Button
                variant="primary"
                size="sm"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploadProgress !== null}
                icon={Upload}
              >
                {t('user.upload', undefined, locale)}
              </Button>
            </>
          )}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void onRefresh()}
            disabled={loadingEntries}
            icon={RefreshCw}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
        </div>
      </div>

      {uploadProgress !== null && (
        <Card>
          <CardContent className="space-y-2 p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-ink">{uploadStatusText}</span>
              <div className="flex items-center gap-2">
                <span className="tabular-nums text-muted">
                  {uploadProgress}%
                </span>
                <Button variant="ghost" size="sm" onClick={onCancelUpload}>
                  {t('op.cancel', undefined, locale)}
                </Button>
              </div>
            </div>
            <progress
              value={uploadProgress}
              max={100}
              className="h-1.5 w-full overflow-hidden rounded-full bg-line [&::-moz-progress-bar]:bg-ink [&::-webkit-progress-bar]:bg-line [&::-webkit-progress-value]:bg-ink"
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
              onNavigatePath(pathInput);
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={pathInput}
              onChange={(e) => onPathInputChange(e.target.value)}
              placeholder={t('files.path_placeholder', undefined, locale)}
              aria-label={t('files.path_aria', undefined, locale)}
              className="w-56 font-code text-xs"
            />
            <Button type="submit" variant="secondary" size="sm" icon={FolderOpen}>
              {t('files.open', undefined, locale)}
            </Button>
          </form>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('user.col_name', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_size', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_modified_utc', undefined, locale)}</TableHead>
              <TableHead>{t('files.col_mode_uid_gid', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedEntries.rows.length === 0 ? (
              <TableEmptyRow colSpan={5} message={t('empty.directory', undefined, locale)} loading={loadingEntries} />
            ) : (
              pagedEntries.rows.map((entry) => {
                const fullPath = dirPath ? `${dirPath}/${entry.name}` : entry.name;
                return (
                  <TableRow key={entry.name}>
                    <TableCell>
                      {entry.kind === 'directory' ? (
                        <button
                          type="button"
                          onClick={() => onNavigatePath(fullPath)}
                          className="inline-flex items-center gap-2 font-code text-xs font-medium text-ink hover:underline"
                        >
                          <Folder className="h-3.5 w-3.5 text-muted" />
                          <span>{entry.name}/</span>
                          <ChevronRight className="h-3.5 w-3.5 text-muted" />
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-2 font-code text-xs text-ink">
                          <FileText className="h-3.5 w-3.5 text-muted" />
                          <span>{entry.name}</span>
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {entry.kind === 'directory' ? '-' : byteText(entry.size)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums text-muted">
                      {formatUnixUtc(entry.modified_unix_seconds)}
                    </TableCell>
                    <TableCell className="font-code text-xs tabular-nums text-muted">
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
                            aria-label={t('files.download_aria', { name: entry.name }, locale)}
                            className="inline-flex h-7 w-7 items-center justify-center rounded-md text-muted transition-gamja-fast hover:bg-soft hover:text-ink"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        )}
                        {!fileList?.read_only && (entry.can_move ?? entry.can_delete) && (
                          <IconButton
                            icon={Pencil}
                            label={t('user.rename', undefined, locale)}
                            aria-label={t('files.rename_aria', { name: entry.name }, locale)}
                            onClick={() => onRenameEntry(entry)}
                          />
                        )}
                        {entry.can_delete && (
                          <IconButton
                            icon={Trash2}
                            label={t('user.delete', undefined, locale)}
                            aria-label={t('files.delete_aria', { name: entry.name }, locale)}
                            onClick={() => onDeleteEntry(entry)}
                            className="hover:bg-danger-bg hover:text-danger-strong"
                          />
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
          onPageChange={onEntryPageChange}
          onPageSizeChange={setEntryPageSize}
          ariaLabel={t('files.pagination', undefined, locale)}
        />
      </Card>
    </>
  );
}
