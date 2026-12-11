import { StatusLabel } from '@/components/admin/StatusLabel';
import { RowActions } from '@/components/shared/RowActions';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import type { CursorResource } from '@/hooks/useCursorPage';
import * as React from 'react';
import { RefreshCw, Trash2, UploadCloud } from 'lucide-react';
import { t } from '@/lib/i18n';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText } from '@/lib/format';
import type { Locale, UploadListResponse, UploadSession } from '@/lib/types';
import { describeUploadSessionPhase } from '@/lib/upload';

export interface PendingUploadsCardProps {
  resource: CursorResource<UploadListResponse>;
  locale: Locale;
  uploadBusy: boolean;
  refreshing?: boolean;
  onRefresh: () => Promise<void>;
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onDiscardUpload: (session: UploadSession) => Promise<void>;
}

export function PendingUploadsCard({
  resource,
  locale,
  uploadBusy,
  refreshing = false,
  onRefresh,
  onUploadFile,
  onDiscardUpload,
}: PendingUploadsCardProps) {
  const resumeTargetRef = React.useRef<string | null>(null);
  const resumeInputRef = React.useRef<HTMLInputElement>(null);

  const { navigation, error, updatedAt, refreshing: loading, reload } = resource;
  const pendingUploads = resource.data?.sessions ?? [];
  const hasPages = navigation.hasNext || navigation.hasPrevious;
  const onRetry = () => void reload();
  const subject = t('buckets.unfinished_uploads', undefined, locale);

  if (pendingUploads.length === 0 && !error && !hasPages) return null;

  if (pendingUploads.length === 0 && error && !hasPages) {
    return (
      <StaleNotice
        error={error}
        subject={subject}
        updatedAt={null}
        onRetry={onRetry}
        retrying={loading}
      />
    );
  }

  return (
    <>
      {error && pendingUploads.length > 0 && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={onRetry}
          retrying={loading}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{subject}</CardTitle>
        </CardHeader>
        <input
          ref={resumeInputRef}
          type="file"
          className="hidden"
          disabled={uploadBusy}
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = '';
            const targetId = resumeTargetRef.current;
            resumeTargetRef.current = null;
            if (uploadBusy || !file || !targetId) return;
            const session = pendingUploads.find((sess) => sess.id === targetId);
            if (session && describeUploadSessionPhase(session.status).canResume) {
              void onUploadFile(file, session);
            }
          }}
        />
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('buckets.col_destination')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead>{t('user.col_size')}</TableHead>
              <TableHead className="text-right">{t('detail.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pendingUploads.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject={subject}
                loading={loading}
                error={error}
                emptyMessage={cursorEmptyMessage(
                  navigation,
                  t('empty.items', undefined, locale),
                  locale,
                )}
                onRetry={onRetry}
              />
            ) : (
              pendingUploads.map((sess) => {
                const phase = describeUploadSessionPhase(sess.status);
                const actions = [];
                if (phase.canResume) {
                  actions.push({
                    label: t('op.resume'),
                    ariaLabel: t('buckets.resume_upload_aria', { path: sess.path }),
                    icon: UploadCloud,
                    disabled: uploadBusy,
                    onClick: () => {
                      resumeTargetRef.current = sess.id;
                      resumeInputRef.current?.click();
                    },
                  });
                }
                if (phase.canRefresh) {
                  actions.push({
                    label: t('nav.refresh'),
                    ariaLabel: `${t('nav.refresh')} ${sess.path}`,
                    icon: RefreshCw,
                    disabled: loading || refreshing,
                    onClick: () => void onRefresh(),
                  });
                }
                if (phase.canDiscard) {
                  actions.push({
                    label: t('op.discard'),
                    ariaLabel: t('buckets.discard_upload_aria', { path: sess.path }),
                    icon: Trash2,
                    disabled: uploadBusy,
                    danger: true,
                    onClick: () => void onDiscardUpload(sess),
                  });
                }
                return (
                  <TableRow key={sess.id}>
                    <TableCell className="font-code text-xs">{sess.path}</TableCell>
                    <TableCell>
                      <StatusLabel state={phase.toneState} label={phase.label} />
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {byteText(sess.source.size)}
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions rowLabel={sess.path} inline={actions} />
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <CursorPaginationBar navigation={navigation} ariaLabel={subject} locale={locale} />
      </Card>
    </>
  );
}
