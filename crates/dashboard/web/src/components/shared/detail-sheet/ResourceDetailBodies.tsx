import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { byteText, number, percent, utcTimestamp } from '@/lib/format';
import type { DeviceInfo, TableOverviewView } from '@/lib/types';

export function MicroStoreDetailBody({ device, nodeId }: { device: DeviceInfo; nodeId?: string }) {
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

export function TableDetailBody({ table }: { table: TableOverviewView }) {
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
      <KeyValueRow label="CDC lag" value={number(table.metrics.cdc_events_pending)} mono />
      <KeyValueRow label="Created" value={utcTimestamp(table.created_at_ms)} mono />
    </div>
  );
}
