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
          <SheetTitle>Create Table</SheetTitle>
          <SheetDescription>Define primary key and optional vector or sparse specs.</SheetDescription>
        </SheetHeader>
        <form onSubmit={form.handleCreateTable} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Table Name</label>
              <Input
                required
                value={form.newName}
                onChange={(e) => form.setNewName(e.target.value)}
                placeholder="docs_rag"
                className="font-mono-gamja"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Partition Key</label>
                <Input
                  required
                  value={form.pkName}
                  onChange={(e) => form.setPkName(e.target.value)}
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Type</label>
                <Select value={form.pkKind} onValueChange={(v) => form.setPkKind(v as KeyKind)}>
                  <SelectTrigger aria-label="PK type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">String (S)</SelectItem>
                    <SelectItem value="N">Number (N)</SelectItem>
                    <SelectItem value="B">Binary (B)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-[#161616]">
                  Sort Key (Optional)
                </label>
                <Input
                  value={form.skName}
                  onChange={(e) => form.setSkName(e.target.value)}
                  className="font-mono-gamja"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#161616]">Type</label>
                <Select value={form.skKind} onValueChange={(v) => form.setSkKind(v as KeyKind)}>
                  <SelectTrigger aria-label="SK type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="S">String (S)</SelectItem>
                    <SelectItem value="N">Number (N)</SelectItem>
                    <SelectItem value="B">Binary (B)</SelectItem>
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
            <Button type="submit" variant="primary" disabled={form.busy || !form.newName.trim()}>
              {form.busy ? 'Creating...' : t('user.create', undefined, locale)}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
