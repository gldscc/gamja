import { RowActions } from '@/components/shared/RowActions';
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

export interface TableCardProps {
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

export function TableCard({
  hooks,
  loading,
  busyHookId,
  locale,
  onAddClick,
  onRefresh,
  onToggle,
  onTest,
  onDelete,
}: TableCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const pagedHooks = paginateSlice(hooks, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle>{t('user.webhooks', undefined, locale)}</CardTitle>
        <div className="flex items-center gap-2">
          <Button variant="primary" size="sm" onClick={onAddClick} icon={Plus}>
            {t('webhooks.add', undefined, locale)}
          </Button>
          <Button variant="secondary" size="sm" onClick={onRefresh} disabled={loading} icon={RefreshCw}>
            {t('nav.refresh', undefined, locale)}
          </Button>
        </div>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('user.col_name', undefined, locale)}</TableHead>
            <TableHead>{t('webhooks.col_preset', undefined, locale)}</TableHead>
            <TableHead>URL</TableHead>
            <TableHead>{t('webhooks.col_events', undefined, locale)}</TableHead>
            <TableHead>{t('webhooks.enabled', undefined, locale)}</TableHead>
            <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedHooks.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={6}
              message={
                loading
                  ? t('webhooks.loading', undefined, locale)
                  : t('webhooks.empty', undefined, locale)
              }
            />
          ) : (
            pagedHooks.rows.map((h) => (
              <TableRow key={h.id}>
                <TableCell>
                  <div className="font-medium text-ink">{h.name}</div>
                  <div className="font-code text-2xs text-muted">{h.id}</div>
                </TableCell>
                <TableCell className="font-code text-xs">{h.preset}</TableCell>
                <TableCell className="max-w-xs truncate font-code text-xs">{h.url}</TableCell>
                <TableCell className="max-w-xs truncate font-code text-xs text-muted">
                  {h.filter?.event_types?.length ? h.filter.event_types.join(', ') : '*'}
                </TableCell>
                <TableCell>
                  <Switch
                    checked={h.enabled}
                    disabled={busyHookId === h.id}
                    onCheckedChange={(checked) => onToggle(h, checked)}
                    aria-label={t('webhooks.toggle_aria', { name: h.name }, locale)}
                  />
                </TableCell>
                <TableCell className="text-right">
                  <RowActions
                    rowLabel={h.name}
                    inline={[
                      {
                        label: t('op.test', undefined, locale),
                        icon: Play,
                        disabled: busyHookId === h.id,
                        onClick: () => onTest(h),
                      },
                    ]}
                    menu={[
                      {
                        label: t('user.delete', undefined, locale),
                        ariaLabel: t('webhooks.delete_aria', { name: h.name }, locale),
                        icon: Trash2,
                        danger: true,
                        disabled: busyHookId === h.id,
                        onClick: () => onDelete(h),
                      },
                    ]}
                  />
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
        ariaLabel={t('webhooks.pagination', undefined, locale)}
      />
    </Card>
  );
}
