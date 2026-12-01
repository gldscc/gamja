import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, Tier2EvidenceDossier } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

export interface DossierPanelProps {
  dossier: Tier2EvidenceDossier | null;
  locale: Locale;
}

export function DossierPanel({ dossier, locale }: DossierPanelProps) {
  if (!dossier) {
    return (
      <div className="rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3 text-xs text-[#595959]">
        {t('decision_ai.no_dossier', undefined, locale)}
      </div>
    );
  }

  const cs = dossier.cluster_summary;
  const tm = dossier.target_metrics;
  const targetMetricTiles = [
    { label: 'Disk', value: `${tm.disk_pressure_pct}%` },
    { label: 'Mem', value: `${tm.mem_pressure_pct}%` },
    { label: 'p99', value: `${tm.p99_ms} ms` },
    { label: 'Repl Lag', value: String(tm.repl_lag) },
    { label: 'Scrub', value: `${tm.scrub_pct}%` },
    { label: 'Sub-Quorum', value: String(tm.features?.sub_quorum_groups ?? 0) },
  ];

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-2 font-semibold text-[#161616]">
          {t('decision_ai.cluster_summary', undefined, locale)}
        </div>
        <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5">
          <div>
            <dt className="text-[11px] text-[#595959]">Cluster</dt>
            <dd className="font-mono-gamja text-[#161616]">{cs.cluster_id || '-'}</dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Term / Rev / Quorum</dt>
            <dd className="font-mono-gamja text-[#161616] tabular-nums">
              {`T${cs.term} / R${cs.revision} / Q${cs.quorum_size}`}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Nodes</dt>
            <dd className="font-mono-gamja text-[#161616] tabular-nums">
              {`${cs.healthy_nodes}/${cs.total_nodes} healthy (${cs.degraded_nodes} degraded)`}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-[#595959]">Groups</dt>
            <dd className="font-mono-gamja text-[#161616]">{cs.groups_summary || '-'}</dd>
          </div>
        </dl>
        {cs.agents_summary && (
          <div className="mt-2 border-t border-[#efefef] pt-1.5 font-mono-gamja text-[11px] text-[#595959]">
            {cs.agents_summary}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="font-semibold text-[#161616]">
            {t('decision_ai.target_metrics', undefined, locale)}
          </span>
          <span className="font-mono-gamja text-[11px] text-[#595959]">{tm.target_id}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 font-mono-gamja text-[11px] tabular-nums">
          {targetMetricTiles.map((tile) => (
            <div key={tile.label} className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1">
              <div className="text-[10px] text-[#595959]">{tile.label}</div>
              <div className="font-semibold text-[#161616]">{tile.value}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <span className="font-semibold text-[#161616]">
            {t('decision_ai.maintenance', undefined, locale)}
          </span>
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium',
              dossier.maintenance.conflict_detected
                ? 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]'
                : 'border-[#bbf7d0] bg-[#f0fdf4] text-[#166534]',
            )}
          >
            {dossier.maintenance.conflict_detected ? (
              <AlertTriangle className="h-3 w-3" />
            ) : (
              <CheckCircle2 className="h-3 w-3" />
            )}
            <span>
              {dossier.maintenance.conflict_detected
                ? t('decision_ai.maintenance_conflict', undefined, locale)
                : t('decision_ai.maintenance_clear', undefined, locale)}
            </span>
          </span>
        </div>
        {dossier.maintenance.in_flight.length > 0 && (
          <div className="flex flex-wrap gap-1 pt-1">
            {dossier.maintenance.in_flight.map((item) => (
              <span
                key={item}
                className="rounded border border-[#e7e7e7] bg-[#fafafa] px-1.5 py-0.5 font-mono-gamja text-[10px] text-[#3a3a3a]"
              >
                {item}
              </span>
            ))}
          </div>
        )}
        {dossier.maintenance.conflict_detail && (
          <p className="mt-1.5 text-[11px] text-[#92400e]">{dossier.maintenance.conflict_detail}</p>
        )}
      </div>

      <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs space-y-2">
        <div>
          <div className="text-[11px] font-semibold text-[#161616]">
            {t('decision_ai.blast_radius', undefined, locale)}
          </div>
          <p className="mt-0.5 text-[#3a3a3a]">{dossier.blast_radius}</p>
        </div>
        <div>
          <div className="text-[11px] font-semibold text-[#161616]">
            {t('decision_ai.rollback_plan', undefined, locale)}
          </div>
          <p className="mt-0.5 text-[#3a3a3a]">{dossier.rollback_plan}</p>
        </div>
        {dossier.preflight_results.length > 0 && (
          <div>
            <div className="text-[11px] font-semibold text-[#161616]">
              {t('decision_ai.preflight', undefined, locale)}
            </div>
            <ul className="mt-1 space-y-1 font-mono-gamja text-[11px] text-[#3a3a3a]">
              {dossier.preflight_results.map((item, idx) => (
                <li
                  key={`${idx}-${item.slice(0, 24)}`}
                  className="rounded border border-[#efefef] bg-[#fafafa] px-2 py-1 break-all"
                >
                  {item}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {dossier.recent_events.length > 0 && (
        <div className="rounded-lg border border-[#e7e7e7] bg-[#ffffff] p-3 text-xs">
          <div className="mb-2 font-semibold text-[#161616]">
            {t('decision_ai.recent_events', undefined, locale)}
          </div>
          <ul className="space-y-1.5">
            {dossier.recent_events.map((ev, idx) => (
              <li
                key={`${ev.time_ms}-${idx}`}
                className="rounded border border-[#efefef] bg-[#fafafa] px-2.5 py-1.5"
              >
                <div className="flex items-center justify-between gap-2 font-mono-gamja text-[10px] text-[#595959]">
                  <span>{`${ev.event_type} (${ev.subject})`}</span>
                  <span>{utcTimestamp(ev.time_ms)}</span>
                </div>
                <div className="mt-0.5 text-[11px] text-[#161616]">{ev.summary}</div>
              </li>
            ))}
          </ul>
        </div>
      )}

      <EvidenceHashBox hash={dossier.evidence_hash} locale={locale} />
    </div>
  );
}
