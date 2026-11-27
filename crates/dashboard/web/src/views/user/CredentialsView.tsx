import * as React from 'react';
import { Copy, Globe, KeyRound, RefreshCw, Shield, UserCheck } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApiError,
  getUserEndpoints,
  getUserUsage,
  issueUserStsCredentials,
} from '@/lib/api';
import { formatUsageBytes, formatUsageCount, number, percent, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  Locale,
  Session,
  StsCredentialsResponse,
  UserEndpointsResponse,
  UserUsageResponse,
} from '@/lib/types';

export interface CredentialsViewProps {
  session: Session;
  locale: Locale;
}

export function CredentialsView({ session, locale }: CredentialsViewProps) {
  const { toast } = useToast();
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [endpoints, setEndpoints] = React.useState<UserEndpointsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [usagePage, setUsagePage] = React.useState(1);
  const [usagePageSize, setUsagePageSize] = React.useState(5);
  const [rulePage, setRulePage] = React.useState(1);
  const [rulePageSize, setRulePageSize] = React.useState(5);

  // STS Credential Issuance
  const [stsScope, setStsScope] = React.useState<'all' | 's3' | 'dynamodb'>('all');
  const [stsDuration, setStsDuration] = React.useState('3600');
  const [stsSessionName, setStsSessionName] = React.useState('');
  const [stsBusy, setStsBusy] = React.useState(false);
  const [stsCreds, setStsCreds] = React.useState<StsCredentialsResponse | null>(null);

  const loadData = React.useCallback(async () => {
    setLoading(true);
    const [usageRes, epRes] = await Promise.allSettled([getUserUsage(), getUserEndpoints()]);
    if (usageRes.status === 'fulfilled') {
      setUsage(usageRes.value);
    } else {
      toast('Usage summary unavailable.', 'warning');
    }
    if (epRes.status === 'fulfilled') {
      setEndpoints(epRes.value);
    }
    setLoading(false);
  }, [toast]);

  React.useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleIssueSts(e: React.FormEvent) {
    e.preventDefault();
    if (stsBusy) return;
    setStsBusy(true);
    try {
      const res = await issueUserStsCredentials(
        {
          scope: stsScope,
          duration_secs: Math.max(900, Number(stsDuration) || 3600),
          ...(stsSessionName.trim() ? { role_session_name: stsSessionName.trim() } : {}),
        },
        session.csrf_token,
      );
      setStsCreds(res);
      toast('Temporary STS credentials issued.', 'success');
    } catch (err) {
      toast(
        err instanceof ApiError ? `STS issuance failed (${err.status}).` : 'STS issuance failed.',
        'error',
      );
    } finally {
      setStsBusy(false);
    }
  }

  const vr = session.viewer_range;
  const roles =
    session.role ||
    (vr?.roles?.length ? vr.roles.join(', ') : session.is_admin ? 'Admin' : 'User');
  const groups = vr?.groups?.length ? vr.groups.join(', ') : '-';
  const directoryState = vr?.scim_managed
    ? vr.scim_active
      ? 'SCIM Active'
      : 'SCIM Suspended'
    : 'Direct / Local';

  const spaces = usage?.spaces ?? [];
  const summary = usage?.summary ?? null;
  const totalBytes = summary?.total_logical_bytes ?? null;
  const pagedSpaces = paginateSlice(spaces, usagePage, usagePageSize);
  const rules = vr?.rules ?? [];
  const pagedRules = paginateSlice(rules, rulePage, rulePageSize);

  const endpointRows = [
    { key: 'S3', value: endpoints?.s3 || '-' },
    { key: 'Table', value: endpoints?.table || endpoints?.dynamodb || '-' },
    { key: 'Registry', value: endpoints?.registry || '-' },
    { key: 'WebDAV', value: endpoints?.webdav || '-' },
    { key: 'NFS', value: endpoints?.nfs || '-' },
  ];

  const stsExportSnippet = stsCreds
    ? `export AWS_ACCESS_KEY_ID="${stsCreds.access_key_id}"\nexport AWS_SECRET_ACCESS_KEY="${stsCreds.secret_access_key}"\nexport AWS_SESSION_TOKEN="${stsCreds.session_token}"`
    : '';

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-[#595959]" />
              <span>Principal Identity</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="divide-y divide-[#efefef] py-2 text-xs">
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Principal ID</span>
              <span className="font-mono-gamja font-semibold text-[#161616]">
                {session.principal || '-'}
              </span>
            </div>
            {vr?.display_name && (
              <div className="flex items-center justify-between gap-4 py-2.5">
                <span className="text-[#595959]">Display Name</span>
                <span className="text-[#161616]">{vr.display_name}</span>
              </div>
            )}
            {vr?.email && (
              <div className="flex items-center justify-between gap-4 py-2.5">
                <span className="text-[#595959]">Email</span>
                <span className="font-mono-gamja text-[#161616]">{vr.email}</span>
              </div>
            )}
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Provider</span>
              <span className="font-mono-gamja uppercase text-[#161616]">
                {vr?.provider || session.provider || 'local'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Directory</span>
              <span className="text-[#161616]">{directoryState}</span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Session Expires</span>
              <span className="font-mono-gamja text-[#161616]">
                {utcTimestamp(session.expires_at * 1000)}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#595959]" />
              <span>RBAC Scopes & Permissions</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="divide-y divide-[#efefef] py-2 text-xs">
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Access Level</span>
              <span className="font-mono-gamja font-semibold text-[#161616]">
                {vr?.access_level || (session.is_admin ? 'full_admin' : 'user')}
              </span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Roles</span>
              <span className="font-mono-gamja text-[#161616]">{roles}</span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Groups</span>
              <span className="font-mono-gamja text-[#161616]">{groups}</span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Buckets Scope</span>
              <span className="font-mono-gamja text-[#161616]">
                {vr?.spaces?.buckets
                  ? `${vr.spaces.buckets.count} (${vr.spaces.buckets.accessible ? 'accessible' : 'none'})`
                  : '-'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">File Shares Scope</span>
              <span className="font-mono-gamja text-[#161616]">
                {vr?.spaces?.files
                  ? `${vr.spaces.files.count} (${vr.spaces.files.accessible ? 'accessible' : 'none'})`
                  : '-'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <span className="text-[#595959]">Registry Scope</span>
              <span className="font-mono-gamja text-[#161616]">
                {vr?.spaces?.registry
                  ? vr.spaces.registry.accessible
                    ? vr.spaces.registry.can_push
                      ? 'pull & push'
                      : 'pull only'
                    : 'none'
                  : '-'}
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#595959]" />
              <span>STS Temporary Credentials (S3 / DynamoDB)</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <form onSubmit={handleIssueSts} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Select
                value={stsScope}
                onValueChange={(v) => setStsScope(v as 'all' | 's3' | 'dynamodb')}
              >
                <SelectTrigger aria-label="STS scope">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">S3 + DynamoDB</SelectItem>
                  <SelectItem value="s3">S3 Only</SelectItem>
                  <SelectItem value="dynamodb">DynamoDB / Table</SelectItem>
                </SelectContent>
              </Select>

              <Select value={stsDuration} onValueChange={setStsDuration}>
                <SelectTrigger aria-label="STS duration">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="900">15 minutes</SelectItem>
                  <SelectItem value="3600">1 hour</SelectItem>
                  <SelectItem value="14400">4 hours</SelectItem>
                  <SelectItem value="43200">12 hours</SelectItem>
                </SelectContent>
              </Select>

              <Button type="submit" variant="primary" disabled={stsBusy}>
                {stsBusy ? 'Issuing...' : t('user.issue_sts', undefined, locale)}
              </Button>
            </form>

            <Input
              value={stsSessionName}
              onChange={(e) => setStsSessionName(e.target.value)}
              placeholder="Optional role session name (e.g. ci-runner)"
              className="font-mono-gamja text-xs"
            />

            {stsCreds && (
              <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-[#161616]">Issued Credentials</span>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void navigator.clipboard
                        .writeText(stsExportSnippet)
                        .then(() => toast('Export snippet copied.', 'success'))
                    }
                  >
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy Env</span>
                  </Button>
                </div>
                <div className="space-y-1 font-mono-gamja text-[11px]">
                  <div className="truncate">AccessKeyId: {stsCreds.access_key_id}</div>
                  <div className="truncate">SecretAccessKey: {stsCreds.secret_access_key}</div>
                  <div className="truncate">SessionToken: {stsCreds.session_token}</div>
                  <div className="text-[#595959]">
                    Expires:{' '}
                    {typeof stsCreds.expiration === 'number'
                      ? utcTimestamp(stsCreds.expiration * 1000)
                      : stsCreds.expiration}
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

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
                    void navigator.clipboard
                      .writeText(ep.value)
                      .then(() => toast(`${ep.key} endpoint copied.`))
                  }
                >
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy</span>
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">
              {t('usage.total_logical', undefined, locale)}
            </div>
            <div className="mt-1 font-mono-gamja text-lg font-semibold tabular-nums">
              {formatUsageBytes(totalBytes, summary?.truncated)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">
              {t('usage.buckets_logical', undefined, locale)}
            </div>
            <div className="mt-1 font-mono-gamja text-lg font-semibold tabular-nums">
              {formatUsageBytes(summary?.bucket_logical_bytes ?? null, summary?.truncated)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">
              {t('usage.shares_logical', undefined, locale)}
            </div>
            <div className="mt-1 font-mono-gamja text-lg font-semibold tabular-nums">
              {formatUsageBytes(summary?.share_logical_bytes ?? null, summary?.truncated)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-[11px] font-medium text-[#595959]">
              {t('usage.registry_logical', undefined, locale)}
            </div>
            <div className="mt-1 font-mono-gamja text-lg font-semibold tabular-nums">
              {formatUsageBytes(summary?.registry_logical_bytes ?? null, summary?.truncated)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>Quota & Storage Usage Breakdown</CardTitle>
          <Button variant="secondary" size="sm" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Space</TableHead>
              <TableHead>Kind</TableHead>
              <TableHead>Logical Bytes</TableHead>
              <TableHead>Items</TableHead>
              <TableHead>Share</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedSpaces.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                  {loading ? 'Loading usage...' : 'No storage spaces recorded.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedSpaces.rows.map((sp) => {
                const sharePct =
                  totalBytes && totalBytes > 0 && sp.logical_bytes != null
                    ? percent(sp.logical_bytes, totalBytes)
                    : null;
                return (
                  <TableRow key={`${sp.kind}-${sp.id}`}>
                    <TableCell className="font-mono-gamja text-xs font-medium">
                      {sp.name || sp.id}
                    </TableCell>
                    <TableCell className="text-xs uppercase text-[#595959]">{sp.kind}</TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {formatUsageBytes(sp.logical_bytes, sp.truncated)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {formatUsageCount(sp.item_count, sp.truncated)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {sharePct !== null ? `${number(sharePct, 1)}%` : '-'}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={spaces.length}
          page={pagedSpaces.window.page}
          pageSize={usagePageSize}
          onPageChange={setUsagePage}
          onPageSizeChange={setUsagePageSize}
          ariaLabel="Credentials usage pagination"
        />
      </Card>

      {rules.length > 0 && (
        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle>Effective RBAC Rules ({rules.length})</CardTitle>
          </CardHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Resource</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Object</TableHead>
                <TableHead>Effect</TableHead>
                <TableHead>Source</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedRules.rows.map((rule, idx) => (
                <TableRow key={`${rule.resource}-${rule.action}-${rule.object}-${idx}`}>
                  <TableCell className="font-mono-gamja text-xs">{rule.resource}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">{rule.action}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">{rule.object}</TableCell>
                  <TableCell className="font-mono-gamja text-xs uppercase">{rule.effect}</TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
                    {rule.source || '-'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <PaginationBar
            total={rules.length}
            page={pagedRules.window.page}
            pageSize={rulePageSize}
            onPageChange={setRulePage}
            onPageSizeChange={setRulePageSize}
            ariaLabel="RBAC rules pagination"
          />
        </Card>
      )}
    </div>
  );
}
