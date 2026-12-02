import { Copy, Globe } from 'lucide-react';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { UserEndpointsResponse } from '@/lib/types';

export interface ServiceEndpointsCardProps {
  endpoints: UserEndpointsResponse | null;
}

export function ServiceEndpointsCard({ endpoints }: ServiceEndpointsCardProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();

  const endpointRows = [
    { key: 'S3', value: endpoints?.s3 || '-' },
    { key: 'Table', value: endpoints?.table || endpoints?.dynamodb || '-' },
    { key: 'Registry', value: endpoints?.registry || '-' },
    { key: 'WebDAV', value: endpoints?.webdav || '-' },
    { key: 'NFS', value: endpoints?.nfs || '-' },
  ];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-[#595959]" />
          <span>Service Endpoints</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="divide-y divide-[#efefef] py-1 text-xs">
        {endpointRows.map((ep) => (
          <div key={ep.key} className="flex items-center justify-between gap-3 py-2">
            <span className="w-20 shrink-0 font-medium text-[#595959]">{ep.key}</span>
            <span className="min-w-0 flex-1 truncate font-mono-gamja text-[#161616]">
              {ep.value}
            </span>
            <Button
              variant="secondary"
              size="sm"
              disabled={ep.value === '-'}
              onClick={() =>
                void copy(ep.value, { onSuccess: () => toast(`${ep.key} endpoint copied.`) })
              }
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
