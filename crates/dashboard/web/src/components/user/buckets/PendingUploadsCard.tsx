import { RowActions } from '@/components/shared/RowActions';
import { StaleNotice } from '@/components/shared/state';
import * as React from 'react';
import { Trash2, UploadCloud } from 'lucide-react';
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
import type { Locale, UploadSession } from '@/lib/types';

export interface PendingUploadsCardProps {
  pendingUploads: UploadSession[];
  error: Error | null;
  updatedAt: number | null;
  loading: boolean;
  locale: Locale;
  uploadBusy: boolean;
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onDiscardUpload: (session: UploadSession) => Promise<void>;
  onRetry: () => void;
}

export function PendingUploadsCard({
  pendingUploads,
  error,
  updatedAt,
  loading,
  locale,
  uploadBusy,
  onUploadFile,
  onDiscardUpload,
  onRetry,
}: PendingUploadsCardProps) {
  const resumeTargetRef = React.useRef<string | null>(null);
  const resumeInputRef = React.useRef<HTMLInputElement>(null);

  if (pendingUploads.length === 0 && !error) return null;

  if (pendingUploads.length === 0 && error) {
    return (
      <StaleNotice
        error={error}
        subject={t('buckets.unfinished_uploads', undefined, locale)}
        updatedAt={null}
        onRetry={onRetry}
        retrying={loading}
      />
    );
  }

  return (
    <>
      {error && (
        <StaleNotice
          error={error}
          subject={t('buckets.unfinished_uploads', undefined, locale)}
          updatedAt={updatedAt}
          onRetry={onRetry}
          retrying={loading}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{t('buckets.unfinished_uploads', undefined, locale)}</CardTitle>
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
          if (session) void onUploadFile(file, session);
        }}
      />
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('buckets.col_destination')}</TableHead>
            <TableHead>{t('user.col_size')}</TableHead>
            <TableHead className="text-right">{t('detail.actions')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pendingUploads.map((sess) => (
            <TableRow key={sess.id}>
              <TableCell className="font-code text-xs">{sess.path}</TableCell>
              <TableCell className="text-xs tabular-nums">
                {byteText(sess.source.size)}
              </TableCell>
              <TableCell className="text-right">
                <RowActions
                  rowLabel={sess.path}
                  inline={[
                    {
                      label: t('op.resume'),
                      ariaLabel: t('buckets.resume_upload_aria', { path: sess.path }),
                      icon: UploadCloud,
                      disabled: uploadBusy,
                      onClick: () => {
                        resumeTargetRef.current = sess.id;
                        resumeInputRef.current?.click();
                      },
                    },
                    {
                      label: t('op.discard'),
                      ariaLabel: t('buckets.discard_upload_aria', { path: sess.path }),
                      icon: Trash2,
                      disabled: uploadBusy,
                      danger: true,
                      onClick: () => void onDiscardUpload(sess),
                    },
                  ]}
                />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Card>
    </>
  );
}
