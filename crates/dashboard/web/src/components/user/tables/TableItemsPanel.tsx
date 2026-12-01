import * as React from 'react';
import { FileJson, Play, Plus, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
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
import { ApiError, deleteUserTableItem, putUserTableItem, updateUserTableItem } from '@/lib/api';
import { formatTableKey } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRequestOptions, Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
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
  const { toast } = useToast();
  const [itemPageSize, setItemPageSize] = React.useState(10);
  const [itemEditorOpen, setItemEditorOpen] = React.useState(false);
  const [itemEditorMode, setItemEditorMode] = React.useState<'put' | 'update'>('put');
  const [editingKey, setEditingKey] = React.useState<Record<string, unknown> | null>(null);
  const [itemJson, setItemJson] = React.useState('{\n  "pk": "doc#1",\n  "sk": "v1"\n}');
  const [deleteItemTarget, setDeleteItemTarget] = React.useState<TableItemRecord | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function handleSaveItem(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(itemJson) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Item JSON must be an object.');
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Invalid JSON.', 'error');
      return;
    }

    setBusy(true);
    try {
      if (itemEditorMode === 'put') {
        await putUserTableItem(activeTable.name, parsed, csrfToken, branchRequestOptions);
        toast('Item saved.', 'success');
      } else {
        await updateUserTableItem(
          activeTable.name,
          editingKey ?? extractItemKey(parsed, activeTable),
          parsed,
          csrfToken,
          branchRequestOptions,
        );
        toast('Item updated.', 'success');
      }
      setItemEditorOpen(false);
      await onRunQuery();
    } catch (err) {
      toast(err instanceof ApiError ? `Save failed (${err.status}).` : 'Save failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem() {
    if (!deleteItemTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTableItem(
        activeTable.name,
        extractItemKey(deleteItemTarget, activeTable),
        csrfToken,
        branchRequestOptions,
      );
      toast('Item deleted.', 'success');
      setDeleteItemTarget(null);
      await onRunQuery();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status}).` : 'Delete failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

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

      <Dialog open={itemEditorOpen} onOpenChange={setItemEditorOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{itemEditorMode === 'put' ? 'PutItem' : 'UpdateItem'}</DialogTitle>
            <DialogDescription>Edit item JSON for {activeTable.name}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSaveItem} className="space-y-3">
            <textarea
              rows={10}
              value={itemJson}
              onChange={(e) => setItemJson(e.target.value)}
              aria-label="Item JSON"
              className="w-full rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616] focus:border-[#161616] focus:outline-none"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => setItemEditorOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Saving...' : 'Save Item'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteItemTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteItemTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete item</AlertDialogTitle>
            <AlertDialogDescription>
              Delete item{' '}
              {deleteItemTarget
                ? formatTableKey(extractItemKey(deleteItemTarget, activeTable), USER_TABLE_KEY_FORMAT)
                : ''}
              ?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteItem()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
