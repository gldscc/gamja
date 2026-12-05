import { Copy, Globe } from 'lucide-react';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { UserEndpointsResponse } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface ServiceEndpointsCardProps {
  endpoints: UserEndpointsResponse | null;
}

export function ServiceEndpointsCard({ endpoints }: ServiceEndpointsCardProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();

  const endpointRows = [
    { key: 'S3', value: endpoints?.s3 || '-' },
    { key: t('credentials.ep_table'), value: endpoints?.table || endpoints?.dynamodb || '-' },
    { key: t('credentials.ep_registry'), value: endpoints?.registry || '-' },
    { key: 'WebDAV', value: endpoints?.webdav || '-' },
    { key: 'NFS', value: endpoints?.nfs || '-' },
  ];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-muted" />
          <span>{t('credentials.service_endpoints')}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="divide-y divide-line-soft py-1 text-xs">
        {endpointRows.map((ep) => (
          <div key={ep.key} className="flex items-center justify-between gap-3 py-2">
            <span className="w-20 shrink-0 font-medium text-muted">{ep.key}</span>
            <span className="min-w-0 flex-1 truncate font-code text-ink">
              {ep.value}
            </span>
            <Button
              variant="secondary"
              size="sm"
              disabled={ep.value === '-'}
              onClick={() =>
                void copy(ep.value, { onSuccess: () => toast(t('credentials.endpoint_copied', { name: ep.key })) })
              }
              icon={Copy}
            >
              {t('user.copy')}
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
