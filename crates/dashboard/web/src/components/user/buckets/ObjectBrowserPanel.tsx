import * as React from 'react';
import { Copy, Search } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice } from '@/components/shared/state';
import { useToast } from '@/components/shared/notifications';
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
  scopeKey: string;
  selectedBucket: string;
  prefix: string;
  prefixInput: string;
  onPrefixInputChange: (val: string) => void;
  onNavigatePrefix: (nextPrefix: string) => void;
  catalogPage: UserCatalogResponse | null;
  loadingObjects: boolean;
  objectsError: Error | null;
  objectsUpdatedAt: number | null;
  objectPage: number;
  onObjectPageChange: (page: number) => void;
  uploadBusy: boolean;
  uploadProgress: number | null;
  uploadStatusText: string;
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onCancelUpload: () => void;
  pendingUploads: UploadSession[];
  pendingUploadsError: Error | null;
  pendingUploadsUpdatedAt: number | null;
  onDiscardUpload: (session: UploadSession) => Promise<void>;
  s3Endpoint: string | null;
  locale: Locale;
  onOpenMkdir: () => void;
  onRefresh: () => Promise<void>;
  onCopyObject: (obj: BucketObject) => void;
  onPresignObject: (obj: BucketObject) => void;
  onDeleteObject: (obj: BucketObject) => void;
}

export function ObjectBrowserPanel({
  scopeKey,
  selectedBucket,
  prefix,
  prefixInput,
  onPrefixInputChange,
  onNavigatePrefix,
  catalogPage,
  loadingObjects,
  objectsError,
  objectsUpdatedAt,
  objectPage,
  onObjectPageChange,
  uploadBusy,
  uploadProgress,
  uploadStatusText,
  onUploadFile,
  onCancelUpload,
  pendingUploads,
  pendingUploadsError,
  pendingUploadsUpdatedAt,
  onDiscardUpload,
  s3Endpoint,
  locale,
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
        key={'toolbar:' + scopeKey}
        selectedBucket={selectedBucket}
        prefix={prefix}
        canMkdir={Boolean(catalogPage?.can_mkdir)}
        canUpload={Boolean(catalogPage?.can_upload)}
        loadingObjects={loadingObjects}
        uploadBusy={uploadBusy}
        uploadProgress={uploadProgress}
        uploadStatusText={uploadStatusText}
        locale={locale}
        onNavigatePrefix={onNavigatePrefix}
        onOpenMkdir={onOpenMkdir}
        onUploadFile={onUploadFile}
        onCancelUpload={onCancelUpload}
        onRefresh={onRefresh}
      />

      {allRows.length > 0 && objectsError && (
        <StaleNotice
          error={objectsError}
          subject={t('user.objects', undefined, locale)}
          updatedAt={objectsUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={loadingObjects}
        />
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
              placeholder={t('buckets.prefix_placeholder', undefined, locale)}
              aria-label={t('buckets.prefix_aria', undefined, locale)}
              className="w-56 font-code text-xs"
            />
            <Button type="submit" variant="secondary" size="sm" icon={Search}>
              {t('user.search', undefined, locale)}
            </Button>
          </form>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('user.col_name', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_size', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_modified_utc', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <ObjectBrowserRows
              rows={pagedRows.rows}
              selectedBucket={selectedBucket}
              loadingObjects={loadingObjects}
              objectsError={allRows.length === 0 ? objectsError : null}
              locale={locale}
              onRetry={() => void onRefresh()}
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
          ariaLabel={t('buckets.objects_pagination', undefined, locale)}
        />
      </Card>

      <PendingUploadsCard
        key={'pending:' + scopeKey}
        pendingUploads={pendingUploads}
        error={pendingUploadsError}
        updatedAt={pendingUploadsUpdatedAt}
        loading={loadingObjects}
        locale={locale}
        uploadBusy={uploadBusy}
        onUploadFile={onUploadFile}
        onDiscardUpload={onDiscardUpload}
        onRetry={() => void onRefresh()}
      />

      {s3Endpoint && (
        <Card>
          <CardHeader>
            <CardTitle>{t('buckets.s3_cli', undefined, locale)}</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                const cmd = `aws --endpoint-url '${s3Endpoint}' s3 ls 's3://${selectedBucket}/'`;
                void copy(cmd, { onSuccess: () => toast(t('buckets.cli_copied', undefined, locale)) });
              }}
              icon={Copy}
            >
              {t('user.copy', undefined, locale)}
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-xs text-ink">
              {`aws --endpoint-url '${s3Endpoint}' s3 ls 's3://${selectedBucket}/'`}
            </pre>
          </CardContent>
        </Card>
      )}
    </>
  );
}
