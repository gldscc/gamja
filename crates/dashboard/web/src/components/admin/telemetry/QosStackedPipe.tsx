import { compact, number, percent } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { QosPipeStats } from '../types';

export function QosStackedPipe({ qos }: { qos: QosPipeStats }) {
  const total = Math.max(1, qos.p0 + qos.p1 + qos.p2);
  const p0W = (qos.p0 / total) * 320;
  const p1W = (qos.p1 / total) * 320;
  const p2W = Math.max(0, 320 - p0W - p1W);

  const lanes = [
    { label: 'P0 Control', value: qos.p0, pct: percent(qos.p0, total), dotClass: 'bg-[#161616]' },
    { label: 'P1 Data', value: qos.p1, pct: percent(qos.p1, total), dotClass: 'bg-[#525252]' },
    { label: 'P2 Bulk', value: qos.p2, pct: percent(qos.p2, total), dotClass: 'bg-[#a3a3a3]' },
  ];

  return (
    <div className="space-y-3">
      <svg viewBox="0 0 320 22" className="h-5.5 w-full rounded-md" role="img" aria-label="GJRPC01 3-tier QoS pipe">
        <rect x="0" y="2" width="320" height="18" rx="4" fill="#f3f3f3" />
        <rect x="0" y="2" width={p0W} height="18" rx="4" fill="#161616" />
        <rect x={p0W} y="2" width={p1W} height="18" fill="#525252" />
        <rect x={p0W + p1W} y="2" width={p2W} height="18" rx="3" fill="#a3a3a3" />
      </svg>

      <div className="grid grid-cols-3 gap-2 text-xs">
        {lanes.map((lane) => (
          <div key={lane.label} className="rounded-lg border border-[#efefef] bg-[#fafafa] px-2.5 py-2">
            <div className="flex items-center gap-1.5 text-[11px] text-[#595959]">
              <span className={cn('h-2 w-2 rounded-xs', lane.dotClass)} />
              <span>{lane.label}</span>
            </div>
            <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
              {compact(lane.value)} <span className="text-[11px] font-normal text-[#595959]">({number(lane.pct, 0)}%)</span>
            </div>
          </div>
        ))}
      </div>

      <div className="flex items-center justify-between border-t border-[#efefef] pt-2.5 text-xs">
        <span className="text-[#595959]">QUIC Transport Share</span>
        <span className="font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {number(qos.quic_pct, 1)}%
        </span>
      </div>
      <div className="flex items-center justify-between text-xs">
        <span className="text-[#595959]">Credit Stalls</span>
        <span
          className={cn(
            'font-mono-gamja font-semibold tabular-nums',
            qos.credit_stalls > 0 ? 'text-[#b45309]' : 'text-[#161616]',
          )}
        >
          {number(qos.credit_stalls)}
        </span>
      </div>
    </div>
  );
}
