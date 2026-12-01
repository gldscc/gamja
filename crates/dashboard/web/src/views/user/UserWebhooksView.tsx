import * as React from 'react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { Locale } from '@/lib/types';
import { UserWebhookCreateSheet } from './webhooks/UserWebhookCreateSheet';
import { UserWebhookDlqCard } from './webhooks/UserWebhookDlqCard';
import { UserWebhooksTableCard } from './webhooks/UserWebhooksTableCard';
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
    <Tabs value={tab} onValueChange={(v) => setTab(v === 'dlq' ? 'dlq' : 'hooks')}>
      <TabsList>
        <TabsTrigger value="hooks">Webhooks</TabsTrigger>
        <TabsTrigger value="dlq">DLQ</TabsTrigger>
      </TabsList>

      <TabsContent value="hooks" className="space-y-4">
        <UserWebhooksTableCard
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
        <UserWebhookDlqCard
          dlq={dlq}
          busyDlqId={busyDlqId}
          replayingAll={replayingAll}
          onReplayOne={(id) => void replayOne(id)}
          onReplayAll={() => void replayAll()}
        />
      </TabsContent>

      <UserWebhookCreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        saving={saving}
        locale={locale}
        onSubmit={saveHook}
      />
    </Tabs>
  );
}
