import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import type { AutoRagFormState } from './autoRagForm';

export interface AutoRagDenseEmbedFieldsProps {
  form: AutoRagFormState;
  locale: Locale;
  onPatch: (patch: Partial<AutoRagFormState>) => void;
}

export function AutoRagDenseEmbedFields({
  form,
  locale,
  onPatch,
}: AutoRagDenseEmbedFieldsProps) {
  return (
    <div className="space-y-3 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
      <div className="space-y-1">
        <label className="block text-xs font-medium text-[#161616]">
          {t('autorag.embed_url', undefined, locale)}
        </label>
        <Input
          required
          value={form.embedUrl}
          onChange={(e) => onPatch({ embedUrl: e.target.value })}
          placeholder="https://api.example.com/v1/embeddings"
          className="font-mono-gamja text-xs"
        />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#161616]">
            {t('autorag.embed_model', undefined, locale)}
          </label>
          <Input
            required
            value={form.embedModel}
            onChange={(e) => onPatch({ embedModel: e.target.value })}
            placeholder="text-embedding-3-small"
            className="font-mono-gamja text-xs"
          />
        </div>
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#161616]">
            {t('autorag.embed_dims', undefined, locale)}
          </label>
          <Input
            type="number"
            min={1}
            max={16384}
            value={form.embedDims}
            onChange={(e) => onPatch({ embedDims: e.target.value })}
            className="font-mono-gamja text-xs tabular-nums"
          />
        </div>
      </div>
      <div className="space-y-1">
        <label className="block text-xs font-medium text-[#161616]">
          {t('autorag.embed_key', undefined, locale)}
        </label>
        <Input
          type="password"
          value={form.embedKey}
          onChange={(e) => onPatch({ embedKey: e.target.value })}
          placeholder="sk-..."
          autoComplete="off"
          className="font-mono-gamja text-xs"
        />
      </div>
      <div className="flex items-center justify-between">
        <span className="text-xs text-[#595959]">Allow local loopback</span>
        <Switch
          checked={form.allowLoopback}
          onCheckedChange={(allowLoopback) => onPatch({ allowLoopback })}
          aria-label="Allow local loopback"
        />
      </div>
    </div>
  );
}
