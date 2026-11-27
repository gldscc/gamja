import { Activity, Bot, Cpu, HardDrive, Layers, Wrench } from 'lucide-react';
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
import { byteText, latency, number, percent, statusLabel, statusTone, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  AgentCardView,
  AutopilotContext,
  DeviceInfo,
  MaintenanceKind,
  TableOverviewView,
} from '@/lib/types';
import { cn } from '@/lib/utils';

export type DetailTarget =
  | { kind: 'node'; agent: AgentCardView }
  | { kind: 'micro_store'; device: DeviceInfo; nodeId?: string }
  | { kind: 'table'; table: TableOverviewView };

export type DetailNodeAction = 'node_drain' | 'gc_trigger' | 'scrub' | 'node_cordon' | 'node_uncordon';

export interface DetailSheetProps {
  target: DetailTarget | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onNodeAction?: (action: DetailNodeAction, targetId: string) => void;
  onTableAction?: (action: 'table_split_partition' | 'table_compact_vectors', table: TableOverviewView) => void;
  onAskPilot?: (context: AutopilotContext) => void;
}

const BADGE_CLASSES = {
  solid: 'bg-[#161616] text-[#fafafa] border-[#161616]',
  neutral: 'bg-[#f3f3f3] text-[#161616] border-[#e7e7e7]',
  outline: 'bg-[#ffffff] text-[#595959] border-[#e7e7e7]',
  danger: 'bg-[#fef2f2] text-[#991b1b] border-[#fecaca]',
  warn: 'bg-[#fffbeb] text-[#92400e] border-[#fde68a]',
};

function StatusPill({ state }: { state: string }) {
  const tone = statusTone(state);
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium',
        BADGE_CLASSES[tone],
      )}
    >
      {statusLabel(state)}
    </span>
  );
}

function KeyValueRow({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-[#efefef] py-2 text-xs last:border-b-0">
      <span className="text-[#595959]">{label}</span>
      <span className={cn('text-right text-[#161616]', mono && 'font-mono-gamja')}>{value}</span>
    </div>
  );
}

function MaintenanceBadges({ items }: { items?: MaintenanceKind[] }) {
  const active = items ?? [];
  return (
    <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
      <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
        <Wrench className="h-3.5 w-3.5" />
        <span>{t('detail.maintenance')}</span>
      </div>
      {active.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {active.map((kind) => (
            <span
              key={kind}
              className="inline-flex items-center rounded-md border border-[#fde68a] bg-[#fffbeb] px-2 py-0.5 font-mono-gamja text-[11px] font-medium text-[#92400e]"
            >
              {kind}
            </span>
          ))}
        </div>
      ) : (
        <p className="text-xs text-[#666666]">{t('detail.none')}</p>
      )}
    </div>
  );
}

function buildPilotContext(target: DetailTarget): AutopilotContext {
  if (target.kind === 'node') {
    const { agent } = target;
    return {
      kind: 'node',
      id: agent.node_id,
      summary: `Node ${agent.node_id} (${agent.node_state}) at ${agent.rpc_addr}`,
      metrics: {
        disk_committed_bytes: agent.disk.committed_bytes,
        disk_capacity_bytes: agent.disk.capacity_bytes,
        memory_used_bytes: agent.memory.used_bytes,
        memory_budget_bytes: agent.memory.budget_bytes,
        in_flight_maintenance: agent.in_flight_maintenance ?? [],
        p99_ms: agent.p99_ms ?? null,
      },
    };
  }
  if (target.kind === 'micro_store') {
    const { device, nodeId } = target;
    const id = `device-${String(device.id).padStart(2, '0')}`;
    return {
      kind: 'micro_store',
      id,
      summary: `Micro-Store ${id} (${device.state}, ${device.kind})${nodeId ? ` on ${nodeId}` : ''}`,
      metrics: {
        uuid: device.uuid,
        capacity_bytes: device.capacity_bytes,
        committed_bytes: device.committed_bytes,
        pending_bytes: device.pending_bytes,
      },
    };
  }
  const { table } = target;
  return {
    kind: 'table',
    id: table.name,
    summary: `Table ${table.name} (${table.partition_count} partitions, epoch ${table.directory_epoch})`,
    metrics: {
      table_id: table.table_id,
      item_count: table.metrics.item_count,
      total_bytes: table.metrics.total_bytes,
      cdc_events_pending: table.metrics.cdc_events_pending,
      vector_indexes: table.vector_indexes.length,
    },
  };
}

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
                  ? `device-${String(target.device.id).padStart(2, '0')}`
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
                #{number(target.table.table_id)} / {number(target.table.partition_count)} partitions / epoch{' '}
                {number(target.table.directory_epoch)}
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

          {target.kind === 'node' && onNodeAction && (
            <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3">
              <div className="text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
                {t('detail.actions')}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onNodeAction('node_drain', target.agent.node_id)}
                >
                  {t('cluster.drain')}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onNodeAction('gc_trigger', target.agent.node_id)}
                >
                  {t('cluster.gc')}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onNodeAction('scrub', target.agent.node_id)}
                >
                  {t('cluster.scrub')}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    onNodeAction(
                      target.agent.node_state === 'cordoned' ? 'node_uncordon' : 'node_cordon',
                      target.agent.node_id,
                    )
                  }
                >
                  {target.agent.node_state === 'cordoned'
                    ? t('cluster.uncordon')
                    : t('cluster.cordon')}
                </Button>
              </div>
            </div>
          )}

          {target.kind === 'micro_store' && onNodeAction && (
            <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3">
              <div className="text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
                {t('detail.actions')}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    onNodeAction(
                      'gc_trigger',
                      target.nodeId || `device-${String(target.device.id).padStart(2, '0')}`,
                    )
                  }
                >
                  {t('cluster.gc')}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    onNodeAction(
                      'scrub',
                      target.nodeId || `device-${String(target.device.id).padStart(2, '0')}`,
                    )
                  }
                >
                  {t('cluster.scrub')}
                </Button>
              </div>
            </div>
          )}

          {target.kind === 'table' && onTableAction && (
            <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3">
              <div className="text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
                {t('detail.actions')}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onTableAction('table_split_partition', target.table)}
                >
                  {t('tables.split')}
                </Button>
                {target.table.vector_indexes.length > 0 && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => onTableAction('table_compact_vectors', target.table)}
                  >
                    {t('tables.compact')}
                  </Button>
                )}
              </div>
            </div>
          )}
        </SheetBody>

        <SheetFooter className="justify-between">
          <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            {t('op.cancel')}
          </Button>
          {onAskPilot && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => onAskPilot(pilotContext)}
            >
              <Bot className="h-3.5 w-3.5" />
              <span>{t('detail.ask_pilot')}</span>
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

function NodeDetailBody({ agent }: { agent: AgentCardView }) {
  const leaseGranted = agent.memory_lease?.granted_bytes ?? agent.memory.used_bytes;
  const leaseBudget = agent.memory_lease?.budget_bytes ?? agent.memory.budget_bytes;
  const leasePct =
    agent.memory_lease?.pressure_pct ?? percent(leaseGranted, leaseBudget);
  const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);

  return (
    <>
      <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
          <Activity className="h-3.5 w-3.5" />
          <span>{t('detail.latency')}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 text-center">
          <div className="rounded-md border border-[#efefef] bg-[#ffffff] p-2">
            <div className="text-[10px] text-[#595959]">p50</div>
            <div className="font-mono-gamja text-sm font-semibold text-[#161616]">
              {agent.p50_ms != null ? `${latency(agent.p50_ms)} ms` : '-'}
            </div>
          </div>
          <div className="rounded-md border border-[#efefef] bg-[#ffffff] p-2">
            <div className="text-[10px] text-[#595959]">p95</div>
            <div className="font-mono-gamja text-sm font-semibold text-[#161616]">
              {agent.p95_ms != null ? `${latency(agent.p95_ms)} ms` : '-'}
            </div>
          </div>
          <div className="rounded-md border border-[#efefef] bg-[#ffffff] p-2">
            <div className="text-[10px] text-[#595959]">p99</div>
            <div className="font-mono-gamja text-sm font-semibold text-[#161616]">
              {agent.p99_ms != null ? `${latency(agent.p99_ms)} ms` : '-'}
            </div>
          </div>
        </div>
      </div>

      <MaintenanceBadges items={agent.in_flight_maintenance} />

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3.5 py-2">
        <div className="py-1.5 text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
          {t('detail.memory_lease')}
        </div>
        <KeyValueRow
          label="Granted / Budget"
          value={`${byteText(leaseGranted)} / ${byteText(leaseBudget)} (${number(leasePct, 1)}%)`}
          mono
        />
        <KeyValueRow
          label="Page cache"
          value={byteText(agent.memory.cache_bytes)}
          mono
        />
        <KeyValueRow
          label="Elastic reclaims / Denials"
          value={`${number(agent.memory_lease?.reclaim_count ?? agent.memory.elastic_reclaims_total)} / ${number(agent.memory_lease?.denials ?? agent.memory.memory_denials_total)}`}
          mono
        />
        <KeyValueRow
          label="Disk utilization"
          value={`${byteText(agent.disk.committed_bytes)} / ${byteText(agent.disk.capacity_bytes)} (${number(diskPct, 1)}%)`}
          mono
        />
        <KeyValueRow
          label="Pending free segments"
          value={number(agent.disk.pending_free_segments)}
          mono
        />
        <KeyValueRow
          label="Last heartbeat"
          value={utcTimestamp(agent.last_heartbeat_ms)}
          mono
        />
      </div>
    </>
  );
}

function MicroStoreDetailBody({ device, nodeId }: { device: DeviceInfo; nodeId?: string }) {
  const usedPct = percent(device.committed_bytes, device.capacity_bytes);
  return (
    <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3.5 py-2">
      {nodeId && <KeyValueRow label="Node" value={nodeId} mono />}
      <KeyValueRow label="Kind" value={device.kind} mono />
      {device.path && <KeyValueRow label="Path" value={device.path} mono />}
      {device.error && <KeyValueRow label="Probe error" value={device.error} />}
      <KeyValueRow label="Registered capacity" value={byteText(device.capacity_bytes)} mono />
      <KeyValueRow label="Observed capacity" value={byteText(device.observed_capacity_bytes)} mono />
      <KeyValueRow
        label="Committed range"
        value={`${byteText(device.committed_bytes)} (${number(usedPct, 1)}%)`}
        mono
      />
      <KeyValueRow label="Pending append" value={byteText(device.pending_bytes)} mono />
      <KeyValueRow
        label="Sector size (L/P)"
        value={`${device.logical_sector_bytes} / ${device.physical_sector_bytes} B`}
        mono
      />
    </div>
  );
}

function TableDetailBody({ table }: { table: TableOverviewView }) {
  const pk = `${table.partition_key.name} (${table.partition_key.kind})`;
  const sk = table.sort_key ? ` / ${table.sort_key.name} (${table.sort_key.kind})` : '';
  return (
    <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3.5 py-2">
      <KeyValueRow label="Primary key" value={`${pk}${sk}`} mono />
      <KeyValueRow
        label="Items / Size"
        value={`${number(table.metrics.item_count)} / ${byteText(table.metrics.total_bytes)}`}
        mono
      />
      <KeyValueRow
        label="Read / Write ops"
        value={`${number(table.metrics.read_ops_total)} / ${number(table.metrics.write_ops_total)}`}
        mono
      />
      <KeyValueRow
        label="Vector / Sparse / Payload"
        value={`${table.vector_indexes.length} / ${table.sparse_indexes.length} / ${table.payload_indexes.length}`}
        mono
      />
      <KeyValueRow
        label="Multi-vector / GSI / LSI"
        value={`${table.multi_vector_indexes.length} / ${table.gsi_count} / ${table.lsi_count}`}
        mono
      />
      <KeyValueRow
        label="CDC lag"
        value={number(table.metrics.cdc_events_pending)}
        mono
      />
      <KeyValueRow label="Created" value={utcTimestamp(table.created_at_ms)} mono />
    </div>
  );
}
