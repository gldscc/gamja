import * as React from 'react';
import { PageTabs } from '@/components/layout/PageTabs';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { CreateSheet } from './webhooks/CreateSheet';
import { DlqCard } from './webhooks/DlqCard';
import { TableCard } from './webhooks/TableCard';
import { useUserWebhooks } from './webhooks/useUserWebhooks';

export interface UserWebhooksViewProps {
  csrfToken: string;
  locale: Locale;
}

export function UserWebhooksView({ csrfToken, locale }: UserWebhooksViewProps) {
  const [tab, setTab] = React.useState<'hooks' | 'dlq'>('hooks');
  const [sheetOpen, setSheetOpen] = React.useState(false);

  const {
    hooks,
    dlq,
    loading,
    busyHookId,
    busyDlqId,
    replayingAll,
    saving,
    loadAll,
    saveHook,
    toggleHook,
    testHook,
    deleteHook,
    replayOne,
    replayAll,
  } = useUserWebhooks(csrfToken);

  return (
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('webhooks.sections', undefined, locale)}
      tabs={[
        { value: 'hooks', label: t('webhooks.tab_hooks', undefined, locale) },
        { value: 'dlq', label: t('webhooks.tab_dlq', undefined, locale) },
      ]}
    >

      <TabsContent value="hooks" className="space-y-4">
        <TableCard
          hooks={hooks}
          loading={loading}
          busyHookId={busyHookId}
          locale={locale}
          onAddClick={() => setSheetOpen(true)}
          onRefresh={() => void loadAll()}
          onToggle={(h, checked) => void toggleHook(h, checked)}
          onTest={(h) => void testHook(h)}
          onDelete={(h) => void deleteHook(h)}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <DlqCard
          dlq={dlq}
          busyDlqId={busyDlqId}
          replayingAll={replayingAll}
          onReplayOne={(id) => void replayOne(id)}
          onReplayAll={() => void replayAll()}
        />
      </TabsContent>

      <CreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        saving={saving}
        locale={locale}
        onSubmit={saveHook}
      />
    </PageTabs>
  );
}
