import * as React from 'react';
import { ChevronRight, FolderOpen, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatUsageBytes } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale, ShareInfo, UserUsageResponse } from '@/lib/types';
import { ShareActionDialogs } from './ShareActionDialogs';

export interface ShareListPanelProps {
  shares: ShareInfo[];
  containers: ContainerRecord[];
  canCreateShare: boolean;
  usage: UserUsageResponse | null;
  loadingShares: boolean;
  sharesError: Error | null;
  sharesUpdatedAt: number | null;
  usageError: Error | null;
  csrfToken: string;
  locale: Locale;
  onSelectShareId: (shareId: string) => void;
  onRefresh: () => Promise<void>;
}

export function ShareListPanel({
  shares,
  containers,
  canCreateShare,
  usage,
  loadingShares,
  sharesError,
  sharesUpdatedAt,
  usageError,
  csrfToken,
  locale,
  onSelectShareId,
  onRefresh,
}: ShareListPanelProps) {
  const [shareFilter, setShareFilter] = React.useState('');
  const [sharePage, setSharePage] = React.useState(1);
  const [sharePageSize, setSharePageSize] = React.useState(10);
  const [createShareOpen, setCreateShareOpen] = React.useState(false);
  const [deleteShareTarget, setDeleteShareTarget] = React.useState<ContainerRecord | null>(null);

  const filtered = shares.filter((s) =>
    `${s.name ?? ''} ${s.host ?? ''}`.toLowerCase().includes(shareFilter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, sharePage, sharePageSize);

  return (
    <>
      {shares.length > 0 && sharesError && (
        <StaleNotice
          error={sharesError}
          subject="File shares"
          updatedAt={sharesUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={loadingShares}
        />
      )}
      {usageError && !sharesError && (
        <StaleNotice
          error={usageError}
          subject="Share usage"
          updatedAt={null}
          onRetry={() => void onRefresh()}
          retrying={loadingShares}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.shares', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <Input
                value={shareFilter}
                onChange={(e) => {
                  setShareFilter(e.target.value);
                  setSharePage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label="Filter file shares"
                className="pl-8 text-xs"
              />
            </div>
            {canCreateShare && (
              <Button variant="primary" size="sm" onClick={() => setCreateShareOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>{t('user.new_share', undefined, locale)}</span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRefresh()}
              disabled={loadingShares}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t('nav.refresh', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Share</TableHead>
              <TableHead>NFSv4 Endpoint</TableHead>
              <TableHead>Mode</TableHead>
              <TableHead>Usage</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject="File shares"
                loading={loadingShares}
                error={shares.length === 0 ? sharesError : null}
                emptyMessage="No file shares available."
                onRetry={() => void onRefresh()}
              />
            ) : (
              paged.rows.map((share) => {
                const rec = containers.find(
                  (c) => c.kind === 'share' && (c.id === share.id || c.name === share.name),
                );
                const sp = usage?.spaces.find(
                  (u) => u.kind === 'share' && (u.id === share.id || u.name === share.name),
                );
                return (
                  <TableRow key={share.id}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectShareId(share.id)}
                        className="inline-flex items-center gap-2 text-xs font-medium text-ink hover:underline"
                      >
                        <FolderOpen className="h-3.5 w-3.5 text-muted" />
                        <span>{share.name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-muted" />
                      </button>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs text-muted">
                      {share.host}:{share.port}
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex rounded-full border border-line bg-canvas px-2 py-0.5 text-2xs font-medium text-ink">
                        {share.read_only ? 'Read-only' : 'Read/Write'}
                      </span>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="text-right">
                      {rec?.can_delete && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-muted hover:text-danger-strong"
                          onClick={() => setDeleteShareTarget(rec)}
                          aria-label={`Delete share ${share.name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={sharePageSize}
          onPageChange={setSharePage}
          onPageSizeChange={setSharePageSize}
          ariaLabel="File shares pagination"
        />
      </Card>

      <ShareActionDialogs
        createOpen={createShareOpen}
        onCreateOpenChange={setCreateShareOpen}
        deleteTarget={deleteShareTarget}
        onDeleteTargetChange={setDeleteShareTarget}
        csrfToken={csrfToken}
        locale={locale}
        onRefresh={onRefresh}
      />
    </>
  );
}
