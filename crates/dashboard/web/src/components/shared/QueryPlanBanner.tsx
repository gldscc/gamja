import { number } from '@/lib/format';
import type { QueryPlanInfo } from '@/lib/types';

export interface QueryPlanBannerProps {
  plan: QueryPlanInfo;
}

export function QueryPlanBanner({ plan }: QueryPlanBannerProps) {
  const bps = Number(plan.selectivity_bps);
  const selPct = Number.isFinite(bps) ? `${(bps / 100).toFixed(2)}% (${number(bps)} bps)` : '-';
  return (
    <div className="grid grid-cols-1 gap-2 rounded-lg border border-line bg-canvas p-3 text-xs sm:grid-cols-3">
      <div>
        <div className="text-muted">Execution Plan</div>
        <div className="mt-0.5 font-mono-gamja font-semibold text-ink">
          {plan.execution_path}
        </div>
      </div>
      <div>
        <div className="text-muted">Estimated Candidates</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-ink">
          {number(plan.estimated_candidates)}
        </div>
      </div>
      <div>
        <div className="text-muted">Selectivity</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-ink">
          {selPct}
        </div>
      </div>
    </div>
  );
}
