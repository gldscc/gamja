import * as React from 'react';
import { Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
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
                    className="h-7 w-7 text-muted hover:text-danger-strong"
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
  );
}
