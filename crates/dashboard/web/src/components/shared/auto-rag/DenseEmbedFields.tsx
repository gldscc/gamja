import { FormField } from '@/components/shared/FormField';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import type { AutoRagFormState } from './autoRagForm';

export interface DenseEmbedFieldsProps {
  form: AutoRagFormState;
  locale: Locale;
  onPatch: (patch: Partial<AutoRagFormState>) => void;
  existingApiKeyMask?: string | null;
  endpointChanged?: boolean;
}

export function DenseEmbedFields({
  form,
  locale,
  onPatch,
  existingApiKeyMask,
  endpointChanged = false,
}: DenseEmbedFieldsProps) {
  return (
    <div className="space-y-3 rounded-lg border border-line bg-canvas p-3">
      <FormField label={t('autorag.embed_url', undefined, locale)} className="space-y-1">
        {({ id }) => (
          <Input
            id={id}
            required
            value={form.embedUrl}
            onChange={(e) => onPatch({ embedUrl: e.target.value })}
            placeholder="https://api.example.com/v1/embeddings"
            className="font-code text-xs"
          />
        )}
      </FormField>
      <div className="grid grid-cols-2 gap-3">
        <FormField label={t('autorag.embed_model', undefined, locale)} className="space-y-1">
          {({ id }) => (
            <Input
              id={id}
              required
              value={form.embedModel}
              onChange={(e) => onPatch({ embedModel: e.target.value })}
              placeholder="text-embedding-3-small"
              className="font-code text-xs"
            />
          )}
        </FormField>
        <FormField label={t('autorag.embed_dims', undefined, locale)} className="space-y-1">
          {({ id }) => (
            <Input
              id={id}
              type="number"
              min={1}
              max={16384}
              value={form.embedDims}
              onChange={(e) => onPatch({ embedDims: e.target.value })}
              className="font-code text-xs tabular-nums"
            />
          )}
        </FormField>
      </div>
      <FormField label={t('autorag.embed_key', undefined, locale)} className="space-y-1">
        {({ id }) => (
          <>
            <Input
              id={id}
              type="password"
              value={form.embedKey}
              onChange={(e) => onPatch({ embedKey: e.target.value })}
              placeholder="sk-..."
              autoComplete="off"
              aria-describedby={existingApiKeyMask ? `${id}-hint` : undefined}
              className="font-code text-xs"
            />
            {existingApiKeyMask && (
              <p id={`${id}-hint`} className="text-xs text-muted">
                {t(
                  endpointChanged ? 'autorag.embed_key_cleared_on_url' : 'autorag.embed_key_keep',
                  { mask: existingApiKeyMask },
                  locale,
                )}
              </p>
            )}
          </>
        )}
      </FormField>
      <FormField
        label={t('autorag.allow_loopback', undefined, locale)}
        className="flex items-center justify-between space-y-0"
        labelClassName="font-normal text-muted"
      >
        {(control) => (
          <Switch
            {...control}
            checked={form.allowLoopback}
            onCheckedChange={(allowLoopback) => onPatch({ allowLoopback })}
          />
        )}
      </FormField>
    </div>
  );
}
