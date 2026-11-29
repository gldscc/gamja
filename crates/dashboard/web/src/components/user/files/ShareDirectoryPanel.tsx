import * as React from 'react';
import {
  ChevronRight,
  Download,
  FileText,
  Folder,
  FolderPlus,
  Pencil,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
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
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { FileEntry, FileListResponse, Locale, ShareInfo } from '@/lib/types';

function formatUnixUtc(seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return '-';
  return new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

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
          <Button variant="secondary" size="sm" onClick={onBackToShares}>
            {t('user.shares', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <button
            type="button"
            onClick={() => onNavigatePath('')}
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
                  onClick={() => onNavigatePath(subPath)}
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
            <Button variant="secondary" size="sm" onClick={onOpenMkdir}>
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
                  if (file) void onUploadFile(file);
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
            onClick={() => void onRefresh()}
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
                <Button variant="ghost" size="sm" onClick={onCancelUpload}>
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
              onNavigatePath(pathInput);
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={pathInput}
              onChange={(e) => onPathInputChange(e.target.value)}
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
                          onClick={() => onNavigatePath(fullPath)}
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
                            onClick={() => onRenameEntry(entry)}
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
                            onClick={() => onDeleteEntry(entry)}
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
          onPageChange={onEntryPageChange}
          onPageSizeChange={setEntryPageSize}
          ariaLabel="Files pagination"
        />
      </Card>
    </>
  );
}
