import * as React from 'react';
import {
  ChevronRight,
  Copy,
  Download,
  Files,
  Folder,
  FolderPlus,
  Layers,
  Link2,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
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
import type { BucketObject, Locale, UploadSession, UserCatalogResponse } from '@/lib/types';

type ObjectRow =
  | { kind: 'prefix'; name: string; fullPrefix: string }
  | { kind: 'object'; name: string; obj: BucketObject };

function formatUnixUtc(seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return '-';
  return new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

export interface ObjectBrowserPanelProps {
  selectedBucket: string;
  prefix: string;
  prefixInput: string;
  onPrefixInputChange: (val: string) => void;
  onNavigatePrefix: (nextPrefix: string) => void;
  catalogPage: UserCatalogResponse | null;
  loadingObjects: boolean;
  objectPage: number;
  onObjectPageChange: (page: number) => void;
  uploadProgress: number | null;
  uploadStatusText: string;
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onCancelUpload: () => void;
  pendingUploads: UploadSession[];
  onDiscardUpload: (session: UploadSession) => Promise<void>;
  s3Endpoint: string | null;
  locale: Locale;
  onBackToBuckets: () => void;
  onMountBucket: () => void;
  onOpenMkdir: () => void;
  onRefresh: () => Promise<void>;
  onCopyObject: (obj: BucketObject) => void;
  onPresignObject: (obj: BucketObject) => void;
  onDeleteObject: (obj: BucketObject) => void;
}

export function ObjectBrowserPanel({
  selectedBucket,
  prefix,
  prefixInput,
  onPrefixInputChange,
  onNavigatePrefix,
  catalogPage,
  loadingObjects,
  objectPage,
  onObjectPageChange,
  uploadProgress,
  uploadStatusText,
  onUploadFile,
  onCancelUpload,
  pendingUploads,
  onDiscardUpload,
  s3Endpoint,
  locale,
  onBackToBuckets,
  onMountBucket,
  onOpenMkdir,
  onRefresh,
  onCopyObject,
  onPresignObject,
  onDeleteObject,
}: ObjectBrowserPanelProps) {
  const { toast } = useToast();
  const [objectPageSize, setObjectPageSize] = React.useState(10);
  const [resumeSessionTarget, setResumeSessionTarget] = React.useState<UploadSession | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const resumeInputRef = React.useRef<HTMLInputElement>(null);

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

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={onBackToBuckets}>
            {t('user.buckets', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <button
            type="button"
            onClick={() => onNavigatePrefix('')}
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
                  onClick={() => onNavigatePrefix(partPath)}
                  className="rounded px-1.5 py-0.5 font-mono-gamja text-[#161616] hover:bg-[#f3f3f3]"
                >
                  {part}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={onMountBucket}>
            <Layers className="h-3.5 w-3.5" />
            <span>{t('projections.mount_action', undefined, locale)}</span>
          </Button>
          {catalogPage?.can_mkdir && (
            <Button variant="secondary" size="sm" onClick={onOpenMkdir}>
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
          <CardTitle>{t('user.objects', undefined, locale)}</CardTitle>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onNavigatePrefix(prefixInput);
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={prefixInput}
              onChange={(e) => onPrefixInputChange(e.target.value)}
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
                        onClick={() => onNavigatePrefix(row.fullPrefix)}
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
                          onClick={() => onCopyObject(row.obj)}
                          aria-label={`Copy ${row.obj.key}`}
                          title={t('user.copy', undefined, locale)}
                        >
                          <Files className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-[#595959] hover:text-[#161616]"
                          onClick={() => onPresignObject(row.obj)}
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
                            onClick={() => onDeleteObject(row.obj)}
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
          onPageChange={onObjectPageChange}
          onPageSizeChange={setObjectPageSize}
          ariaLabel="Objects pagination"
        />
      </Card>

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
                void onUploadFile(file, resumeSessionTarget).finally(() =>
                  setResumeSessionTarget(null),
                );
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
                        onClick={() => void onDiscardUpload(sess)}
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
    </>
  );
}
