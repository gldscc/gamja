import { RowActions } from '@/components/shared/RowActions';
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
import type { UploadSession } from '@/lib/types';

export interface PendingUploadsCardProps {
  pendingUploads: UploadSession[];
  onUploadFile: (file: File, resumeSession?: UploadSession) => Promise<void>;
  onDiscardUpload: (session: UploadSession) => Promise<void>;
}

export function PendingUploadsCard({
  pendingUploads,
  onUploadFile,
  onDiscardUpload,
}: PendingUploadsCardProps) {
  const [resumeSessionTarget, setResumeSessionTarget] = React.useState<UploadSession | null>(null);
  const resumeInputRef = React.useRef<HTMLInputElement>(null);

  if (pendingUploads.length === 0) return null;

  return (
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
                      ariaLabel: `Resume upload ${sess.path}`,
                      icon: UploadCloud,
                      onClick: () => {
                        setResumeSessionTarget(sess);
                        resumeInputRef.current?.click();
                      },
                    },
                    {
                      label: t('op.discard'),
                      ariaLabel: `Discard upload ${sess.path}`,
                      icon: Trash2,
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
  );
}
