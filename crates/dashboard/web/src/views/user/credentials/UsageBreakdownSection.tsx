import * as React from 'react';
import { RefreshCw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatUsageBytes, formatUsageCount, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserUsageResponse } from '@/lib/types';

export interface UsageBreakdownSectionProps {
  usage: UserUsageResponse | null;
  loading: boolean;
  locale: Locale;
  onRefresh: () => void;
}

export function UsageBreakdownSection({
  usage,
  loading,
  locale,
  onRefresh,
}: UsageBreakdownSectionProps) {
  const [usagePage, setUsagePage] = React.useState(1);
  const [usagePageSize, setUsagePageSize] = React.useState(5);

  const spaces = usage?.spaces ?? [];
  const summary = usage?.summary ?? null;
  const totalBytes = summary?.total_logical_bytes ?? null;
  const pagedSpaces = paginateSlice(spaces, usagePage, usagePageSize);

  const summaryCards = [
    {
      label: t('usage.total_logical', undefined, locale),
      value: formatUsageBytes(totalBytes, summary?.truncated),
    },
    {
      label: t('usage.buckets_logical', undefined, locale),
      value: formatUsageBytes(summary?.bucket_logical_bytes ?? null, summary?.truncated),
    },
    {
      label: t('usage.shares_logical', undefined, locale),
      value: formatUsageBytes(summary?.share_logical_bytes ?? null, summary?.truncated),
    },
    {
      label: t('usage.registry_logical', undefined, locale),
      value: formatUsageBytes(summary?.registry_logical_bytes ?? null, summary?.truncated),
    },
  ];

  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        {summaryCards.map((item) => (
          <Card key={item.label}>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium text-[#595959]">{item.label}</div>
              <div className="mt-1 font-mono-gamja text-lg font-semibold tabular-nums">
                {item.value}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>Quota & Storage Usage Breakdown</CardTitle>
          <Button variant="secondary" size="sm" onClick={onRefresh} disabled={loading}>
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
              <TableEmptyRow
                colSpan={5}
                message={loading ? 'Loading usage...' : 'No storage spaces recorded.'}
                className="py-8 text-[#595959]"
              />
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
    </>
  );
}
