import * as React from 'react';
import { Copy, KeyRound } from 'lucide-react';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { createDavCredentials } from '@/lib/api';
import type { DavCredentialsResponse, ShareInfo } from '@/lib/types';

export interface ShareMountCardsProps {
  share: ShareInfo;
  davEndpoint: string | null;
  csrfToken: string;
}

export function ShareMountCards({ share, davEndpoint, csrfToken }: ShareMountCardsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [davCreds, setDavCreds] = React.useState<DavCredentialsResponse | null>(null);

  React.useEffect(() => {
    setDavCreds(null);
  }, [share.id]);

  async function handleIssueDavCredentials() {
    try {
      const creds = await createDavCredentials(csrfToken);
      setDavCreds(creds);
    } catch {
      toast('Failed to generate WebDAV credentials.', 'error');
    }
  }

  const nfsHost =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const mountCmd = `sudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${
    share.read_only ? ',ro' : ''
  } '${nfsHost}:${share.export_path || '/'}' '/mnt/${share.id}'`;

  const davUrl = davEndpoint
    ? `${davEndpoint}${encodeURIComponent(share.id)}/`
    : `${typeof window !== 'undefined' ? window.location.origin : ''}/dav/${encodeURIComponent(share.id)}/`;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>NFSv4.0 Mount</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(mountCmd, { onSuccess: () => toast('Mount command copied.') })
            }
          >
            <Copy className="h-3.5 w-3.5" />
            <span>Copy</span>
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616]">
            {mountCmd}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>WebDAV Mount</CardTitle>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                const baseUrl = davEndpoint
                  ? `${davEndpoint}${encodeURIComponent(share.id)}/`
                  : `${window.location.origin}/dav/${encodeURIComponent(share.id)}/`;
                const cmd = `sudo mount -t davfs '${baseUrl}' '/mnt/${share.id}'`;
                void copy(cmd, {
                  onSuccess: () => toast('WebDAV mount snippet copied.', 'success'),
                });
              }}
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy Mount</span>
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void handleIssueDavCredentials()}>
              <KeyRound className="h-3.5 w-3.5" />
              <span>Issue Password</span>
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          <pre className="overflow-x-auto rounded-lg border border-[#efefef] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616]">
            {davUrl}
          </pre>
          {davCreds && (
            <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs">
              <div className="font-mono-gamja">User: {davCreds.username}</div>
              <div className="mt-1 flex items-center justify-between gap-2 font-mono-gamja">
                <span className="truncate">Pass: {davCreds.password}</span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void copy(davCreds.password, {
                      onSuccess: () => toast('Password copied.'),
                    })
                  }
                >
                  Copy
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
