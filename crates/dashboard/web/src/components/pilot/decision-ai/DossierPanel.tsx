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
      <div className="rounded-lg border border-line bg-canvas p-3 text-xs text-muted">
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
      <div className="rounded-lg border border-line bg-surface p-3 text-xs">
        <div className="mb-2 font-semibold text-ink">
          {t('decision_ai.cluster_summary', undefined, locale)}
        </div>
        <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5">
          <div>
            <dt className="text-2xs text-muted">Cluster</dt>
            <dd className="font-mono-gamja text-ink">{cs.cluster_id || '-'}</dd>
          </div>
          <div>
            <dt className="text-2xs text-muted">Term / Rev / Quorum</dt>
            <dd className="font-mono-gamja text-ink tabular-nums">
              {`T${cs.term} / R${cs.revision} / Q${cs.quorum_size}`}
            </dd>
          </div>
          <div>
            <dt className="text-2xs text-muted">Nodes</dt>
            <dd className="font-mono-gamja text-ink tabular-nums">
              {`${cs.healthy_nodes}/${cs.total_nodes} healthy (${cs.degraded_nodes} degraded)`}
            </dd>
          </div>
          <div>
            <dt className="text-2xs text-muted">Groups</dt>
            <dd className="font-mono-gamja text-ink">{cs.groups_summary || '-'}</dd>
          </div>
        </dl>
        {cs.agents_summary && (
          <div className="mt-2 border-t border-line-soft pt-1.5 font-mono-gamja text-2xs text-muted">
            {cs.agents_summary}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-line bg-surface p-3 text-xs">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            {t('decision_ai.target_metrics', undefined, locale)}
          </span>
          <span className="font-mono-gamja text-2xs text-muted">{tm.target_id}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 font-mono-gamja text-2xs tabular-nums">
          {targetMetricTiles.map((tile) => (
            <div key={tile.label} className="rounded border border-line-soft bg-canvas px-2 py-1">
              <div className="text-2xs text-muted">{tile.label}</div>
              <div className="font-semibold text-ink">{tile.value}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-line bg-surface p-3 text-xs">
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            {t('decision_ai.maintenance', undefined, locale)}
          </span>
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-2xs font-medium',
              dossier.maintenance.conflict_detected
                ? 'border-warn-line bg-warn-bg text-warn-strong'
                : 'border-success-line bg-success-bg text-success-strong',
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
                className="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono-gamja text-2xs text-ink-2"
              >
                {item}
              </span>
            ))}
          </div>
        )}
        {dossier.maintenance.conflict_detail && (
          <p className="mt-1.5 text-2xs text-warn-strong">{dossier.maintenance.conflict_detail}</p>
        )}
      </div>

      <div className="rounded-lg border border-line bg-surface p-3 text-xs space-y-2">
        <div>
          <div className="text-2xs font-semibold text-ink">
            {t('decision_ai.blast_radius', undefined, locale)}
          </div>
          <p className="mt-0.5 text-ink-2">{dossier.blast_radius}</p>
        </div>
        <div>
          <div className="text-2xs font-semibold text-ink">
            {t('decision_ai.rollback_plan', undefined, locale)}
          </div>
          <p className="mt-0.5 text-ink-2">{dossier.rollback_plan}</p>
        </div>
        {dossier.preflight_results.length > 0 && (
          <div>
            <div className="text-2xs font-semibold text-ink">
              {t('decision_ai.preflight', undefined, locale)}
            </div>
            <ul className="mt-1 space-y-1 font-mono-gamja text-2xs text-ink-2">
              {dossier.preflight_results.map((item, idx) => (
                <li
                  key={`${idx}-${item.slice(0, 24)}`}
                  className="rounded border border-line-soft bg-canvas px-2 py-1 break-all"
                >
                  {item}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {dossier.recent_events.length > 0 && (
        <div className="rounded-lg border border-line bg-surface p-3 text-xs">
          <div className="mb-2 font-semibold text-ink">
            {t('decision_ai.recent_events', undefined, locale)}
          </div>
          <ul className="space-y-1.5">
            {dossier.recent_events.map((ev, idx) => (
              <li
                key={`${ev.time_ms}-${idx}`}
                className="rounded border border-line-soft bg-canvas px-2.5 py-1.5"
              >
                <div className="flex items-center justify-between gap-2 font-mono-gamja text-2xs text-muted">
                  <span>{`${ev.event_type} (${ev.subject})`}</span>
                  <span>{utcTimestamp(ev.time_ms)}</span>
                </div>
                <div className="mt-0.5 text-2xs text-ink">{ev.summary}</div>
              </li>
            ))}
          </ul>
        </div>
      )}

      <EvidenceHashBox hash={dossier.evidence_hash} locale={locale} />
    </div>
  );
}
