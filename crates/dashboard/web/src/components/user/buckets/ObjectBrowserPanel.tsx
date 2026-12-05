import * as React from 'react';
import { Copy } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale, UploadSession, UserCatalogResponse } from '@/lib/types';
import { ObjectBrowserRows, type ObjectRow } from './ObjectBrowserRows';
import { ObjectBrowserToolbar } from './ObjectBrowserToolbar';
import { PendingUploadsCard } from './PendingUploadsCard';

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
  const { copy } = useCopyToClipboard();
  const [objectPageSize, setObjectPageSize] = React.useState(10);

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

  return (
    <>
      <ObjectBrowserToolbar
        selectedBucket={selectedBucket}
        prefix={prefix}
        canMkdir={Boolean(catalogPage?.can_mkdir)}
        canUpload={Boolean(catalogPage?.can_upload)}
        loadingObjects={loadingObjects}
        uploadProgress={uploadProgress}
        uploadStatusText={uploadStatusText}
        locale={locale}
        onBackToBuckets={onBackToBuckets}
        onNavigatePrefix={onNavigatePrefix}
        onMountBucket={onMountBucket}
        onOpenMkdir={onOpenMkdir}
        onUploadFile={onUploadFile}
        onCancelUpload={onCancelUpload}
        onRefresh={onRefresh}
      />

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
            <ObjectBrowserRows
              rows={pagedRows.rows}
              selectedBucket={selectedBucket}
              loadingObjects={loadingObjects}
              locale={locale}
              onNavigatePrefix={onNavigatePrefix}
              onCopyObject={onCopyObject}
              onPresignObject={onPresignObject}
              onDeleteObject={onDeleteObject}
            />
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

      <PendingUploadsCard
        pendingUploads={pendingUploads}
        onUploadFile={onUploadFile}
        onDiscardUpload={onDiscardUpload}
      />

      {s3Endpoint && (
        <Card>
          <CardHeader>
            <CardTitle>S3 CLI Connection</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                const cmd = `aws --endpoint-url '${s3Endpoint}' s3 ls 's3://${selectedBucket}/'`;
                void copy(cmd, { onSuccess: () => toast('Copied AWS CLI command.') });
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
