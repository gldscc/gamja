import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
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
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import { ApiError, deleteUserTableItem, putUserTableItem, updateUserTableItem } from '@/lib/api';
import { formatTableKey } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
import { USER_TABLE_KEY_FORMAT, extractItemKey } from './tableUtils';

export interface TableItemDialogsProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions: ValidatedBranchOptions;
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
    if (busy || branchRequestOptions === null) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(itemJson) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(t('tables.item_json_object', undefined, locale));
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : t('tables.invalid_json', undefined, locale), 'error');
      return;
    }

    setBusy(true);
    try {
      if (editorMode === 'put') {
        await putUserTableItem(activeTable.name, parsed, csrfToken, branchRequestOptions);
        toast(t('tables.item_saved', undefined, locale), 'success');
      } else {
        await updateUserTableItem(
          activeTable.name,
          editingKey ?? extractItemKey(parsed, activeTable),
          parsed,
          csrfToken,
          branchRequestOptions,
        );
        toast(t('tables.item_updated', undefined, locale), 'success');
      }
      onEditorOpenChange(false);
      await onRunQuery();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('tables.save_failed_status', { status: err.status }, locale)
          : t('tables.save_failed', undefined, locale),
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem() {
    if (!deleteTarget || busy || branchRequestOptions === null) return;
    setBusy(true);
    try {
      await deleteUserTableItem(
        activeTable.name,
        extractItemKey(deleteTarget, activeTable),
        csrfToken,
        branchRequestOptions,
      );
      toast(t('tables.item_deleted', undefined, locale), 'success');
      onDeleteTargetChange(null);
      await onRunQuery();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('tables.delete_failed_status', { status: err.status }, locale)
          : t('tables.delete_failed', undefined, locale),
        'error',
      );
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
            <DialogDescription>
              {t('tables.edit_item_desc', { table: activeTable.name }, locale)}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSaveItem} className="space-y-3">
            <textarea
              rows={10}
              value={itemJson}
              onChange={(e) => onItemJsonChange(e.target.value)}
              aria-label={t('tables.item_json_aria', undefined, locale)}
              className="w-full rounded-lg border border-line bg-canvas p-3 font-code text-xs text-ink focus:border-ink focus:outline-none"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onEditorOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button
                type="submit"
                variant="primary"
                loading={busy}
                disabled={branchRequestOptions === null}
              >
                {t('tables.save_item', undefined, locale)}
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
            <AlertDialogTitle>{t('tables.delete_item_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                'tables.delete_item_confirm',
                {
                  key: deleteTarget
                    ? formatTableKey(extractItemKey(deleteTarget, activeTable), USER_TABLE_KEY_FORMAT)
                    : '',
                },
                locale,
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction
              variant="danger"
              disabled={busy || branchRequestOptions === null}
              onClick={() => void handleDeleteItem()}
            >
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
