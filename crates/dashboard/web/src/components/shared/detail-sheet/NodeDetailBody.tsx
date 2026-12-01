import { Activity, Wrench } from 'lucide-react';
import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { byteText, latency, number, percent, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, MaintenanceKind } from '@/lib/types';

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

export function NodeDetailBody({ agent }: { agent: AgentCardView }) {
  const leaseGranted = agent.memory_lease?.granted_bytes ?? agent.memory.used_bytes;
  const leaseBudget = agent.memory_lease?.budget_bytes ?? agent.memory.budget_bytes;
  const leasePct = agent.memory_lease?.pressure_pct ?? percent(leaseGranted, leaseBudget);
  const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);

  const latencyTiles = [
    { label: 'p50', value: agent.p50_ms },
    { label: 'p95', value: agent.p95_ms },
    { label: 'p99', value: agent.p99_ms },
  ];

  return (
    <>
      <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-[#595959] uppercase">
          <Activity className="h-3.5 w-3.5" />
          <span>{t('detail.latency')}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 text-center">
          {latencyTiles.map((tile) => (
            <div key={tile.label} className="rounded-md border border-[#efefef] bg-[#ffffff] p-2">
              <div className="text-[10px] text-[#595959]">{tile.label}</div>
              <div className="font-mono-gamja text-sm font-semibold text-[#161616]">
                {tile.value != null ? `${latency(tile.value)} ms` : '-'}
              </div>
            </div>
          ))}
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
        <KeyValueRow label="Page cache" value={byteText(agent.memory.cache_bytes)} mono />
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
        <KeyValueRow label="Last heartbeat" value={utcTimestamp(agent.last_heartbeat_ms)} mono />
      </div>
    </>
  );
}
