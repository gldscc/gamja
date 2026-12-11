import { RowActions } from '@/components/shared/RowActions';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { FileJson, Play, Plus, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import type { Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
import { TableItemDialogs } from './TableItemDialogs';
import { exampleTableKeys, extractItemKey, formatTableItemKey } from './tableUtils';

export interface TableItemsPanelProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions: ValidatedBranchOptions;
  items: TableItemRecord[];
  itemsLoading: boolean;
  itemsError: Error | null;
  itemsUpdatedAt: number | null;
  itemMode: 'scan' | 'query' | 'get';
  onItemModeChange: (mode: 'scan' | 'query' | 'get') => void;
  queryPk: string;
  onQueryPkChange: (pk: string) => void;
  querySk: string;
  onQuerySkChange: (sk: string) => void;
  itemPage: number;
  onItemPageChange: (page: number) => void;
  onRunQuery: () => void;
  onRefresh: () => Promise<void>;
  onItemsMutated: () => Promise<void>;
}

export function TableItemsPanel({
  activeTable,
  csrfToken,
  locale,
  branchRequestOptions,
  items,
  itemsLoading,
  itemsError,
  itemsUpdatedAt,
  itemMode,
  onItemModeChange,
  queryPk,
  onQueryPkChange,
  querySk,
  onQuerySkChange,
  itemPage,
  onItemPageChange,
  onRunQuery,
  onRefresh,
  onItemsMutated,
}: TableItemsPanelProps) {
  const [itemPageSize, setItemPageSize] = React.useState(10);
  const [itemEditorOpen, setItemEditorOpen] = React.useState(false);
  const [itemEditorMode, setItemEditorMode] = React.useState<'put' | 'update'>('put');
  const [editingKey, setEditingKey] = React.useState<Record<string, unknown> | null>(null);
  const [itemJson, setItemJson] = React.useState('');
  const [deleteItemTarget, setDeleteItemTarget] = React.useState<TableItemRecord | null>(null);

  const pagedItems = paginateSlice(items, itemPage, itemPageSize);

  return (
    <>
      {items.length > 0 && itemsError && (
        <StaleNotice
          error={itemsError}
          subject={t('tables.tab_items', undefined, locale)}
          updatedAt={itemsUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={itemsLoading}
        />
      )}

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('tables.items_explorer', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={itemMode}
              onValueChange={(v) => onItemModeChange(v as 'scan' | 'query' | 'get')}
            >
              <SelectTrigger
                size="sm"
                className="w-[110px]"
                aria-label={t('tables.item_mode_aria', undefined, locale)}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="scan">Scan</SelectItem>
                <SelectItem value="query">Query</SelectItem>
                <SelectItem value="get">GetItem</SelectItem>
              </SelectContent>
            </Select>
            {itemMode !== 'scan' && (
              <>
                <Input
                  value={queryPk}
                  onChange={(e) => onQueryPkChange(e.target.value)}
                  placeholder={t(
                    'tables.pk_value',
                    { name: activeTable.partition_key.name },
                    locale,
                  )}
                  className="w-36 font-code text-xs"
                />
                {activeTable.sort_key && (
                  <Input
                    value={querySk}
                    onChange={(e) => onQuerySkChange(e.target.value)}
                    placeholder={t(
                      'tables.sk_optional',
                      { name: activeTable.sort_key.name },
                      locale,
                    )}
                    className="w-36 font-code text-xs"
                  />
                )}
              </>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={onRunQuery}
              disabled={itemsLoading || branchRequestOptions === null}
              icon={Play}
            >
              {t('tables.run', undefined, locale)}
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setItemEditorMode('put');
                setEditingKey(null);
                const seed = Object.fromEntries(
                  exampleTableKeys(activeTable).map(({ name, value }) => [name, value]),
                );
                setItemJson(JSON.stringify(seed, null, 2));
                setItemEditorOpen(true);
              }}
              disabled={branchRequestOptions === null}
              icon={Plus}
            >
              PutItem
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('tables.col_key', undefined, locale)}</TableHead>
              <TableHead>{t('tables.col_payload_json', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedItems.rows.length === 0 ? (
              <TableStateRow
                colSpan={3}
                subject={t('tables.tab_items', undefined, locale)}
                emptyMessage={t('empty.items', undefined, locale)}
                loading={itemsLoading}
                error={items.length === 0 ? itemsError : null}
                onRetry={() => void onRefresh()}
              />
            ) : (
              pagedItems.rows.map((item, idx) => {
                const keyLabel = formatTableItemKey(item, activeTable);
                return (
                  <TableRow key={`${pagedItems.window.start + idx}`}>
                    <TableCell className="whitespace-pre-wrap font-code text-xs font-medium">
                      {keyLabel}
                    </TableCell>
                    <TableCell className="max-w-lg truncate font-code text-xs text-muted">
                      {JSON.stringify(item)}
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        rowLabel={keyLabel}
                        inline={[
                          {
                            label: t('op.edit', undefined, locale),
                            ariaLabel: t('tables.edit_item_aria', undefined, locale),
                            icon: FileJson,
                            onClick: () => {
                              setItemEditorMode('update');
                              setEditingKey(extractItemKey(item, activeTable));
                              setItemJson(JSON.stringify(item, null, 2));
                              setItemEditorOpen(true);
                            },
                          },
                          {
                            label: t('user.delete', undefined, locale),
                            ariaLabel: t('tables.delete_item_title', undefined, locale),
                            icon: Trash2,
                            danger: true,
                            onClick: () => setDeleteItemTarget(item),
                          },
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={items.length}
          page={pagedItems.window.page}
          pageSize={itemPageSize}
          onPageChange={onItemPageChange}
          onPageSizeChange={setItemPageSize}
          ariaLabel={t('tables.items_pagination', undefined, locale)}
        />
      </Card>

      <TableItemDialogs
        activeTable={activeTable}
        csrfToken={csrfToken}
        locale={locale}
        branchRequestOptions={branchRequestOptions}
        editorOpen={itemEditorOpen}
        onEditorOpenChange={setItemEditorOpen}
        editorMode={itemEditorMode}
        editingKey={editingKey}
        itemJson={itemJson}
        onItemJsonChange={setItemJson}
        deleteTarget={deleteItemTarget}
        onDeleteTargetChange={setDeleteItemTarget}
        onRunQuery={onItemsMutated}
      />
    </>
  );
}
