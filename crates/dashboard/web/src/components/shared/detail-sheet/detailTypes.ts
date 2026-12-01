import type {
  AgentCardView,
  AutopilotContext,
  DeviceInfo,
  TableOverviewView,
} from '@/lib/types';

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
  onTableAction?: (
    action: 'table_split_partition' | 'table_compact_vectors',
    table: TableOverviewView,
  ) => void;
  onAskPilot?: (context: AutopilotContext) => void;
}

export function formatDeviceLabel(deviceId: number): string {
  return `device-${String(deviceId).padStart(2, '0')}`;
}

export function buildPilotContext(target: DetailTarget): AutopilotContext {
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
    const id = formatDeviceLabel(device.id);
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
