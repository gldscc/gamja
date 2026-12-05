import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { TableIndexSections } from './TableIndexSections';
import { useCreateTableForm, type KeyKind } from './useCreateTableForm';

export interface CreateTableSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  locale: Locale;
  onCreated: () => Promise<void>;
}

export function CreateTableSheet({
  open,
  onOpenChange,
  csrfToken,
  locale,
  onCreated,
}: CreateTableSheetProps) {
  const form = useCreateTableForm({ onOpenChange, csrfToken, onCreated });

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('tables.create_title', undefined, locale)}</SheetTitle>
          <SheetDescription>{t('tables.create_desc', undefined, locale)}</SheetDescription>
        </SheetHeader>
        <form onSubmit={form.handleCreateTable} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">{t('tables.table_name', undefined, locale)}</label>
              <Input
                required
                value={form.newName}
                onChange={(e) => form.setNewName(e.target.value)}
                placeholder="docs_rag"
                className="font-code"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-ink">{t('tables.partition_key', undefined, locale)}</label>
                <Input
                  required
                  value={form.pkName}
                  onChange={(e) => form.setPkName(e.target.value)}
                  className="font-code"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-ink">{t('tables.key_type', undefined, locale)}</label>
                <Select value={form.pkKind} onValueChange={(v) => form.setPkKind(v as KeyKind)}>
                  <SelectTrigger aria-label={t('tables.pk_type_aria', undefined, locale)}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">{t('tables.type_string', undefined, locale)}</SelectItem>
                    <SelectItem value="N">{t('tables.type_number', undefined, locale)}</SelectItem>
                    <SelectItem value="B">{t('tables.type_binary', undefined, locale)}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-ink">
                  {t('tables.sort_key_optional', undefined, locale)}
                </label>
                <Input
                  value={form.skName}
                  onChange={(e) => form.setSkName(e.target.value)}
                  className="font-code"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-ink">{t('tables.key_type', undefined, locale)}</label>
                <Select value={form.skKind} onValueChange={(v) => form.setSkKind(v as KeyKind)}>
                  <SelectTrigger aria-label={t('tables.sk_type_aria', undefined, locale)}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">{t('tables.type_string', undefined, locale)}</SelectItem>
                    <SelectItem value="N">{t('tables.type_number', undefined, locale)}</SelectItem>
                    <SelectItem value="B">{t('tables.type_binary', undefined, locale)}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <TableIndexSections form={form} />
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={form.busy || !form.newName.trim()} loading={form.busy}>
              {t('user.create', undefined, locale)}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
