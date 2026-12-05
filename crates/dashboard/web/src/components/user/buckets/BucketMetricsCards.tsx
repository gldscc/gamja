import { Card, CardContent } from '@/components/ui/card';
import { byteText, formatUsageBytes, number } from '@/lib/format';
import type { BucketQuotaIlmSummary, UserUsageResponse } from '@/lib/types';

export interface BucketMetricsCardsProps {
  selectedBucket: string;
  usage: UserUsageResponse | null;
  bucketSummary: BucketQuotaIlmSummary | null;
}

export function BucketMetricsCards({
  selectedBucket,
  usage,
  bucketSummary,
}: BucketMetricsCardsProps) {
  const bucketSpace = usage?.spaces.find((s) => s.kind === 'bucket' && s.name === selectedBucket);
  const effectiveUsedBytes = bucketSummary?.used_bytes ?? bucketSpace?.logical_bytes ?? null;
  const effectiveObjCount = bucketSummary?.object_count ?? bucketSpace?.item_count ?? null;
  const ilmRules = bucketSummary?.ilm_rules ?? [];

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      <Card>
        <CardContent className="p-3.5">
          <div className="text-[11px] font-medium text-[#595959]">Bucket Usage</div>
          <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
            {formatUsageBytes(effectiveUsedBytes, bucketSpace?.truncated)}
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardContent className="p-3.5">
          <div className="text-[11px] font-medium text-[#595959]">Objects</div>
          <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
            {effectiveObjCount != null ? number(effectiveObjCount) : '-'}
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardContent className="p-3.5">
          <div className="text-[11px] font-medium text-[#595959]">Quota (Soft / Hard)</div>
          <div className="mt-1 font-mono-gamja text-xs font-semibold tabular-nums">
            {bucketSummary?.soft_bytes != null || bucketSummary?.hard_bytes != null
              ? `${byteText(bucketSummary?.soft_bytes)} / ${byteText(bucketSummary?.hard_bytes)}`
              : 'Default'}
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardContent className="p-3.5">
          <div className="text-[11px] font-medium text-[#595959]">ILM Lifecycle</div>
          <div className="mt-1 font-mono-gamja text-xs font-semibold tabular-nums">
            {ilmRules.length > 0
              ? `${ilmRules.filter((r) => r.enabled).length}/${ilmRules.length} active`
              : 'No rules'}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
