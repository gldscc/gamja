import { Bot, Cpu, HardDrive, Layers } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { Button } from '@/components/ui/button';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { DetailActionsSection } from './detail-sheet/DetailActionsSection';
import {
  buildPilotContext,
  formatDeviceLabel,
  type DetailNodeAction,
  type DetailSheetProps,
  type DetailTarget,
} from './detail-sheet/detailTypes';
import { NodeDetailBody } from './detail-sheet/NodeDetailBody';
import { MicroStoreDetailBody, TableDetailBody } from './detail-sheet/ResourceDetailBodies';

export type { DetailNodeAction, DetailSheetProps, DetailTarget };

export function DetailSheet({
  target,
  open,
  onOpenChange,
  onNodeAction,
  onTableAction,
  onAskPilot,
}: DetailSheetProps) {
  if (!target) {
    return (
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('detail.select_item')}</SheetTitle>
          </SheetHeader>
        </SheetContent>
      </Sheet>
    );
  }

  const pilotContext = buildPilotContext(target);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <div className="flex items-center gap-2">
            {target.kind === 'node' && <Cpu className="h-4 w-4 text-[#595959]" />}
            {target.kind === 'micro_store' && <HardDrive className="h-4 w-4 text-[#595959]" />}
            {target.kind === 'table' && <Layers className="h-4 w-4 text-[#595959]" />}
            <SheetTitle>
              {target.kind === 'node'
                ? target.agent.node_id
                : target.kind === 'micro_store'
                  ? formatDeviceLabel(target.device.id)
                  : target.table.name}
            </SheetTitle>
          </div>
          <SheetDescription className="flex items-center gap-2 font-mono-gamja">
            {target.kind === 'node' && (
              <>
                <StatusPill state={target.agent.node_state} />
                <span>{target.agent.rpc_addr}</span>
              </>
            )}
            {target.kind === 'micro_store' && (
              <>
                <StatusPill state={target.device.state} />
                <span>{target.device.uuid}</span>
              </>
            )}
            {target.kind === 'table' && (
              <span>
                #{number(target.table.table_id)} / {number(target.table.partition_count)} partitions
                / epoch {number(target.table.directory_epoch)}
              </span>
            )}
          </SheetDescription>
        </SheetHeader>

        <SheetBody className="space-y-4">
          {target.kind === 'node' && <NodeDetailBody agent={target.agent} />}
          {target.kind === 'micro_store' && (
            <MicroStoreDetailBody device={target.device} nodeId={target.nodeId} />
          )}
          {target.kind === 'table' && <TableDetailBody table={target.table} />}

          <DetailActionsSection
            target={target}
            onNodeAction={onNodeAction}
            onTableAction={onTableAction}
          />
        </SheetBody>

        <SheetFooter className="justify-between">
          <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            {t('op.cancel')}
          </Button>
          {onAskPilot && (
            <Button variant="primary" size="sm" onClick={() => onAskPilot(pilotContext)}>
              <Bot className="h-3.5 w-3.5" />
              <span>{t('detail.ask_pilot')}</span>
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
