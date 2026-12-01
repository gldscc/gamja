import { RefreshCw, ShieldCheck } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import type { ExtendedErasureStatus } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, number, percent } from '@/lib/format';
import type { AgentCardView, ConsoleAdminOp, PreflightReport } from '@/lib/types';

export interface ErasureAndTiersSectionProps {
  agents: AgentCardView[];
  resolvedErasure: ExtendedErasureStatus;
  preflight: PreflightReport | null;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ErasureAndTiersSection({
  agents,
  resolvedErasure,
  preflight,
  onTriggerAdminOp,
}: ErasureAndTiersSectionProps) {
  const primaryNodeId = agents[0]?.node_id ?? 'node-1';

  const hotTotalBytes = agents.reduce(
    (acc, a) => acc + (a.replication?.local_shard_bytes ?? 0),
    0,
  );
  const totalCommittedBytes = agents.reduce((acc, a) => acc + a.disk.committed_bytes, 0);
  const coldTotalBytes = Math.max(0, totalCommittedBytes - hotTotalBytes);
  const hotPct = percent(hotTotalBytes, Math.max(1, totalCommittedBytes));
  const coldPct = Math.max(0, 100 - hotPct);

  const totalStripesHealthy = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_healthy ?? 0),
    0,
  );
  const totalStripesDegraded = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_degraded ?? 0),
    0,
  );
  const totalStripesRepaired = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_repaired ?? 0),
    0,
  );

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>ErasurePolicy::Auto</CardTitle>
          <StatusPill state={typeof resolvedErasure.policy === 'string' ? 'auto' : 'manual'} />
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-[#efefef] bg-[#fafafa] p-3">
              <div className="text-[#595959]">Parity Layout</div>
              <div className="mt-1 font-mono-gamja text-sm font-semibold text-[#161616]">
                {resolvedErasure.parity_layout}
              </div>
            </div>
            <div className="rounded-lg border border-[#efefef] bg-[#fafafa] p-3">
              <div className="text-[#595959]">Fault Tolerance</div>
              <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
                {number(resolvedErasure.node_tolerance)} node(s) · Tier 1{' '}
                {number(resolvedErasure.resolution.tier1_replicas)}x
              </div>
            </div>
          </div>
          <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3 py-2 text-[#595959]">
            {resolvedErasure.resolution.upgrade_blocked_reason ||
              resolvedErasure.resolution.next_upgrade_hint ||
              'Zero-knob placement adapts stripe width automatically as healthy failure domains scale.'}
          </div>
          {preflight && (
            <div className="flex items-center justify-between border-t border-[#efefef] pt-2.5">
              <span className="text-[#595959]">Zero-Knob Preflight</span>
              <StatusPill state={preflight.ready ? 'ready' : 'warn'} />
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Hot / Cold Tiers & Bit-Rot Scrub</CardTitle>
          <Button
            size="sm"
            variant="secondary"
            disabled={agents.length === 0}
            onClick={() =>
              onTriggerAdminOp({
                action: 'repl_reconcile',
                target_node_id: primaryNodeId,
              })
            }
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Trigger Scrub & Reconcile</span>
          </Button>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <svg
            viewBox="0 0 320 14"
            className="h-3.5 w-full rounded"
            role="img"
            aria-label="Hot and cold tier split"
          >
            <rect x="0" y="0" width="320" height="14" rx="4" fill="#f3f3f3" />
            <rect x="0" y="0" width={(hotPct / 100) * 320} height="14" fill="#161616" />
            <rect
              x={(hotPct / 100) * 320}
              y="0"
              width={(coldPct / 100) * 320}
              height="14"
              fill="#0f766e"
            />
          </svg>
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-[#efefef] bg-[#fafafa] p-3">
              <div className="text-[#595959]">Hot Tier (Quorum)</div>
              <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
                {byteText(hotTotalBytes)} ({number(hotPct, 1)}%)
              </div>
            </div>
            <div className="rounded-lg border border-[#efefef] bg-[#fafafa] p-3">
              <div className="text-[#595959]">Cold Tier (EC / LRC)</div>
              <div className="mt-1 font-mono-gamja text-sm font-semibold tabular-nums text-[#161616]">
                {byteText(coldTotalBytes)} ({number(coldPct, 1)}%)
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#efefef] pt-2.5 font-mono-gamja tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-[#161616]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#0f766e]" />
              Healthy {number(totalStripesHealthy)} · Repaired {number(totalStripesRepaired)} ·
              Degraded {number(totalStripesDegraded)}
            </span>
            <Button
              size="sm"
              variant="outline"
              disabled={agents.length === 0}
              onClick={() =>
                onTriggerAdminOp({
                  action: 'gc_trigger',
                  target_node_id: primaryNodeId,
                  dry_run: false,
                })
              }
            >
              Trigger GC
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
