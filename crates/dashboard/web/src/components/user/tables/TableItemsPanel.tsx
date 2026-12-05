import * as React from 'react';
import { FileJson, Play, Plus, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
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
import { formatTableKey } from '@/lib/format';
import type { BranchRequestOptions, Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
import { TableItemDialogs } from './TableItemDialogs';
import { USER_TABLE_KEY_FORMAT, extractItemKey } from './tableUtils';

export interface TableItemsPanelProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions?: BranchRequestOptions;
  items: TableItemRecord[];
  itemsLoading: boolean;
  itemMode: 'scan' | 'query' | 'get';
  onItemModeChange: (mode: 'scan' | 'query' | 'get') => void;
  queryPk: string;
  onQueryPkChange: (pk: string) => void;
  querySk: string;
  onQuerySkChange: (sk: string) => void;
  itemPage: number;
  onItemPageChange: (page: number) => void;
  onRunQuery: () => Promise<void>;
}

export function TableItemsPanel({
  activeTable,
  csrfToken,
  locale,
  branchRequestOptions,
  items,
  itemsLoading,
  itemMode,
  onItemModeChange,
  queryPk,
  onQueryPkChange,
  querySk,
  onQuerySkChange,
  itemPage,
  onItemPageChange,
  onRunQuery,
}: TableItemsPanelProps) {
  const [itemPageSize, setItemPageSize] = React.useState(10);
  const [itemEditorOpen, setItemEditorOpen] = React.useState(false);
  const [itemEditorMode, setItemEditorMode] = React.useState<'put' | 'update'>('put');
  const [editingKey, setEditingKey] = React.useState<Record<string, unknown> | null>(null);
  const [itemJson, setItemJson] = React.useState('{\n  "pk": "doc#1",\n  "sk": "v1"\n}');
  const [deleteItemTarget, setDeleteItemTarget] = React.useState<TableItemRecord | null>(null);

  const pagedItems = paginateSlice(items, itemPage, itemPageSize);

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>Items Explorer</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={itemMode}
              onValueChange={(v) => onItemModeChange(v as 'scan' | 'query' | 'get')}
            >
              <SelectTrigger size="sm" className="w-[110px]" aria-label="Item query mode">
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
                  placeholder={`${activeTable.partition_key.name} value`}
                  className="w-36 font-mono-gamja text-xs"
                />
                {activeTable.sort_key && (
                  <Input
                    value={querySk}
                    onChange={(e) => onQuerySkChange(e.target.value)}
                    placeholder={`${activeTable.sort_key.name} (optional)`}
                    className="w-36 font-mono-gamja text-xs"
                  />
                )}
              </>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRunQuery()}
              disabled={itemsLoading}
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setItemEditorMode('put');
                setEditingKey(null);
                const seed: Record<string, unknown> = {
                  [activeTable.partition_key.name]: 'item#1',
                };
                if (activeTable.sort_key) {
                  seed[activeTable.sort_key.name] = 'v1';
                }
                setItemJson(JSON.stringify(seed, null, 2));
                setItemEditorOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>PutItem</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Key</TableHead>
              <TableHead>Payload JSON</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedItems.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={3} className="py-8 text-center text-xs text-[#595959]">
                  {itemsLoading ? 'Loading items...' : 'No items returned.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedItems.rows.map((item, idx) => {
                const keyObj = extractItemKey(item, activeTable);
                return (
                  <TableRow key={`${pagedItems.window.start + idx}`}>
                    <TableCell className="font-mono-gamja text-xs font-medium">
                      {formatTableKey(keyObj, USER_TABLE_KEY_FORMAT)}
                    </TableCell>
                    <TableCell className="max-w-lg truncate font-mono-gamja text-xs text-[#595959]">
                      {JSON.stringify(item)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setItemEditorMode('update');
                            setEditingKey(keyObj);
                            setItemJson(JSON.stringify(item, null, 2));
                            setItemEditorOpen(true);
                          }}
                        >
                          <FileJson className="h-3.5 w-3.5" />
                          <span>Edit</span>
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                          onClick={() => setDeleteItemTarget(item)}
                          aria-label="Delete item"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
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
          ariaLabel="Table items pagination"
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
        onRunQuery={onRunQuery}
      />
    </>
  );
}
