import { ArrowRight, Info, KeyRound, RotateCcw } from 'lucide-react';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { RDB_MAX_PAGE_LIMIT } from '@/lib/api/rdb';
import type { DataSourceCollectionSchema, DataSourcePageResult } from '@/lib/types/rdb';
import { RdbCellValue } from './RdbCellValue';
import { RdbErrorBanner } from './RdbErrorBanner';

export interface RdbGridPanelProps {
  schema: DataSourceCollectionSchema | null;
  page: DataSourcePageResult | null;
  pageNumber: number;
  pageLimit: number;
  loading: boolean;
  error: Error | null;
  onChangeLimit: (limit: number) => void;
  onFirstPage: () => void;
  onNextPage: () => void;
  onOpenSqlRunner: () => void;
}

const PAGE_LIMIT_OPTIONS = [25, 50, 100, RDB_MAX_PAGE_LIMIT] as const;

export function RdbGridPanel({
  schema,
  page,
  pageNumber,
  pageLimit,
  loading,
  error,
  onChangeLimit,
  onFirstPage,
  onNextPage,
  onOpenSqlRunner,
}: RdbGridPanelProps) {
  if (error) {
    return <RdbErrorBanner error={error} />;
  }

  if (!schema) {
    return (
      <div className="rounded-lg border border-line bg-surface p-6 text-center text-xs text-ink-3">
        Select a table from the tree to inspect its columns and browse rows.
      </div>
    );
  }

  const fullName = schema.collection.namespace
    ? `${schema.collection.namespace}.${schema.collection.name}`
    : schema.collection.name;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface px-4 py-3">
        <div>
          <h3 className="text-sm font-semibold text-ink">{fullName}</h3>
          <div className="text-2xs text-ink-3">
            Database: {schema.collection.container_id}
            {schema.key_fields.length > 0 && ` · Primary key: ${schema.key_fields.join(', ')}`}
          </div>
        </div>

        {schema.paging_supported && (
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1.5 text-xs text-ink-2">
              <span>Rows</span>
              <div className="w-20">
                <Select
                  value={String(pageLimit)}
                  onValueChange={(v) => onChangeLimit(Number(v))}
                >
                  <SelectTrigger size="sm" aria-label="Rows per page">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {PAGE_LIMIT_OPTIONS.map((opt) => (
                      <SelectItem key={opt} value={String(opt)}>
                        {opt}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <Button
              size="sm"
              variant="secondary"
              icon={RotateCcw}
              onClick={onFirstPage}
              disabled={loading || pageNumber <= 1}
            >
              First page
            </Button>
            <Button
              size="sm"
              variant="secondary"
              icon={ArrowRight}
              onClick={onNextPage}
              disabled={loading || !page?.next_cursor}
            >
              Next page
            </Button>
          </div>
        )}
      </div>

      {/* Columns metadata */}
      <div className="rounded-lg border border-line bg-surface overflow-x-auto">
        <div className="border-b border-line px-4 py-2 text-xs font-medium text-ink-2">
          Columns ({schema.fields.length})
        </div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-line bg-canvas text-2xs uppercase text-ink-3">
            <tr>
              <th className="px-3 py-2">Column</th>
              <th className="px-3 py-2">Type</th>
              <th className="px-3 py-2">Nullable</th>
              <th className="px-3 py-2">Key</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {schema.fields.map((field) => (
              <tr key={field.name}>
                <td className="px-3 py-1.5 font-code text-ink">{field.name}</td>
                <td className="px-3 py-1.5 font-code text-ink-2">{field.data_type}</td>
                <td className="px-3 py-1.5 text-ink-2">{field.nullable ? 'YES' : 'NO'}</td>
                <td className="px-3 py-1.5">
                  {field.is_key && (
                    <span className="inline-flex items-center gap-1 rounded bg-accent-bg px-1.5 py-0.5 text-2xs font-medium text-accent-strong">
                      <KeyRound className="h-3 w-3" />
                      PK
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {!schema.paging_supported ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn-line bg-warn-bg px-4 py-3 text-xs text-warn-strong"
        >
          <div className="flex items-center gap-2">
            <Info className="h-4 w-4 shrink-0" />
            <span>{schema.notice ?? 'no primary key: use the SQL runner'}</span>
          </div>
          <Button size="sm" variant="secondary" onClick={onOpenSqlRunner}>
            Open SQL runner
          </Button>
        </div>
      ) : (
        <div className="rounded-lg border border-line bg-surface overflow-x-auto">
          <div className="flex items-center justify-between border-b border-line px-4 py-2 text-xs text-ink-2">
            <span>
              Page {pageNumber} · {page?.rows.length ?? 0} rows
            </span>
            {loading && <span className="text-2xs text-ink-3">Loading…</span>}
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-line bg-canvas text-2xs uppercase text-ink-3">
              <tr>
                {schema.fields.map((f) => (
                  <th key={f.name} className="px-3 py-2 font-code">
                    {f.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {page && page.rows.length > 0 ? (
                page.rows.map((row, rowIdx) => (
                  <tr key={rowIdx} className="hover:bg-canvas">
                    {row.map((cell, colIdx) => (
                      <td key={colIdx} className="px-3 py-1.5">
                        <RdbCellValue value={cell} />
                      </td>
                    ))}
                  </tr>
                ))
              ) : (
                <TableEmptyRow
                  colSpan={Math.max(schema.fields.length, 1)}
                  loading={loading}
                  message="No rows on this page."
                />
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
