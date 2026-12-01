import { number } from '@/lib/format';
import type { QueryPlanInfo } from '@/lib/types';

export interface QueryPlanBannerProps {
  plan: QueryPlanInfo;
}

export function QueryPlanBanner({ plan }: QueryPlanBannerProps) {
  const bps = Number(plan.selectivity_bps);
  const selPct = Number.isFinite(bps) ? `${(bps / 100).toFixed(2)}% (${number(bps)} bps)` : '-';
  return (
    <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs sm:grid-cols-3">
      <div>
        <div className="text-[#595959]">Execution Plan</div>
        <div className="mt-0.5 font-mono-gamja font-semibold text-[#161616]">
          {plan.execution_path}
        </div>
      </div>
      <div>
        <div className="text-[#595959]">Estimated Candidates</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {number(plan.estimated_candidates)}
        </div>
      </div>
      <div>
        <div className="text-[#595959]">Selectivity</div>
        <div className="mt-0.5 font-mono-gamja font-semibold tabular-nums text-[#161616]">
          {selPct}
        </div>
      </div>
    </div>
  );
}
