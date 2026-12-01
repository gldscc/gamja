import * as React from 'react';
import { Play, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { t } from '@/lib/i18n';
import type { HookConfig, Locale } from '@/lib/types';

export interface UserWebhooksTableCardProps {
  hooks: HookConfig[];
  loading: boolean;
  busyHookId: string | null;
  locale: Locale;
  onAddClick: () => void;
  onRefresh: () => void;
  onToggle: (hook: HookConfig, nextEnabled: boolean) => void;
  onTest: (hook: HookConfig) => void;
  onDelete: (hook: HookConfig) => void;
}

export function UserWebhooksTableCard({
  hooks,
  loading,
  busyHookId,
  locale,
  onAddClick,
  onRefresh,
  onToggle,
  onTest,
  onDelete,
}: UserWebhooksTableCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const pagedHooks = paginateSlice(hooks, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle>{t('user.webhooks', undefined, locale)}</CardTitle>
        <div className="flex items-center gap-2">
          <Button variant="primary" size="sm" onClick={onAddClick}>
            <Plus className="h-3.5 w-3.5" />
            <span>Add webhook</span>
          </Button>
          <Button variant="secondary" size="sm" onClick={onRefresh} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Preset</TableHead>
            <TableHead>URL</TableHead>
            <TableHead>Events</TableHead>
            <TableHead>Enabled</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedHooks.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={6}
              message={loading ? 'Loading webhooks...' : 'No resource webhooks configured.'}
              className="py-8 text-[#595959]"
            />
          ) : (
            pagedHooks.rows.map((h) => (
              <TableRow key={h.id}>
                <TableCell>
                  <div className="font-medium text-[#161616]">{h.name}</div>
                  <div className="font-mono-gamja text-[11px] text-[#595959]">{h.id}</div>
                </TableCell>
                <TableCell className="font-mono-gamja text-xs">{h.preset}</TableCell>
                <TableCell className="max-w-xs truncate font-mono-gamja text-xs">{h.url}</TableCell>
                <TableCell className="max-w-xs truncate font-mono-gamja text-xs text-[#595959]">
                  {h.filter?.event_types?.length ? h.filter.event_types.join(', ') : '*'}
                </TableCell>
                <TableCell>
                  <Switch
                    checked={h.enabled}
                    disabled={busyHookId === h.id}
                    onCheckedChange={(checked) => onToggle(h, checked)}
                    aria-label={`Toggle ${h.name}`}
                  />
                </TableCell>
                <TableCell className="text-right">
                  <div className="inline-flex items-center gap-1.5">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busyHookId === h.id}
                      onClick={() => onTest(h)}
                    >
                      <Play className="h-3 w-3" />
                      <span>Test</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busyHookId === h.id}
                      onClick={() => onDelete(h)}
                      aria-label={`Delete ${h.name}`}
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>{t('user.delete', undefined, locale)}</span>
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>

      <PaginationBar
        total={hooks.length}
        page={pagedHooks.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel="User webhooks pagination"
      />
    </Card>
  );
}
