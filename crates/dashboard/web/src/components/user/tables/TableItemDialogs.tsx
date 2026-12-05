import * as React from 'react';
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { ApiError, deleteUserTableItem, putUserTableItem, updateUserTableItem } from '@/lib/api';
import { formatTableKey } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRequestOptions, Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
import { USER_TABLE_KEY_FORMAT, extractItemKey } from './tableUtils';

export interface TableItemDialogsProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions?: BranchRequestOptions;
  editorOpen: boolean;
  onEditorOpenChange: (open: boolean) => void;
  editorMode: 'put' | 'update';
  editingKey: Record<string, unknown> | null;
  itemJson: string;
  onItemJsonChange: (json: string) => void;
  deleteTarget: TableItemRecord | null;
  onDeleteTargetChange: (item: TableItemRecord | null) => void;
  onRunQuery: () => Promise<void>;
}

export function TableItemDialogs({
  activeTable,
  csrfToken,
  locale,
  branchRequestOptions,
  editorOpen,
  onEditorOpenChange,
  editorMode,
  editingKey,
  itemJson,
  onItemJsonChange,
  deleteTarget,
  onDeleteTargetChange,
  onRunQuery,
}: TableItemDialogsProps) {
  const { toast } = useToast();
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
      if (editorMode === 'put') {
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
      onEditorOpenChange(false);
      await onRunQuery();
    } catch (err) {
      toast(err instanceof ApiError ? `Save failed (${err.status}).` : 'Save failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem() {
    if (!deleteTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTableItem(
        activeTable.name,
        extractItemKey(deleteTarget, activeTable),
        csrfToken,
        branchRequestOptions,
      );
      toast('Item deleted.', 'success');
      onDeleteTargetChange(null);
      await onRunQuery();
    } catch (err) {
      toast(err instanceof ApiError ? `Delete failed (${err.status}).` : 'Delete failed.', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog open={editorOpen} onOpenChange={onEditorOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editorMode === 'put' ? 'PutItem' : 'UpdateItem'}</DialogTitle>
            <DialogDescription>Edit item JSON for {activeTable.name}.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSaveItem} className="space-y-3">
            <textarea
              rows={10}
              value={itemJson}
              onChange={(e) => onItemJsonChange(e.target.value)}
              aria-label="Item JSON"
              className="w-full rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 font-mono-gamja text-xs text-[#161616] focus:border-[#161616] focus:outline-none"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onEditorOpenChange(false)}>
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
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) onDeleteTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete item</AlertDialogTitle>
            <AlertDialogDescription>
              Delete item{' '}
              {deleteTarget
                ? formatTableKey(extractItemKey(deleteTarget, activeTable), USER_TABLE_KEY_FORMAT)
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
