import { AlertOctagon, AlertTriangle, CheckCircle2, ChevronRight, Info } from 'lucide-react';
import type { AdminPage } from '@/components/layout/consoleNav';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Card, CardContent } from '@/components/ui/card';
import { cn } from '@/lib/utils';
import type { ClusterHealth, HealthIssue, HealthLevel, HealthSeverity } from './clusterHealth';

const MAX_VISIBLE_ISSUES = 5;

const LEVEL_STYLE: Record<HealthLevel, { icon: typeof CheckCircle2; className: string; label: (n: number) => string }> = {
  healthy: {
    icon: CheckCircle2,
    className: 'text-success-strong',
    label: () => 'Healthy',
  },
  warning: {
    icon: AlertTriangle,
    className: 'text-warn-strong',
    label: (n) => `${n} ${n === 1 ? 'issue needs' : 'issues need'} attention`,
  },
  critical: {
    icon: AlertOctagon,
    className: 'text-danger-strong',
    label: (n) => `${n} ${n === 1 ? 'issue needs' : 'issues need'} attention`,
  },
};

const SEVERITY_STYLE: Record<HealthSeverity, { icon: typeof Info; className: string }> = {
  critical: { icon: AlertOctagon, className: 'text-danger' },
  warning: { icon: AlertTriangle, className: 'text-warn' },
  info: { icon: Info, className: 'text-subtle' },
};

const PANEL_TONE: Record<HealthLevel, string> = {
  healthy: 'border-success-line',
  warning: 'border-warn-line',
  critical: 'border-danger-line',
};

export interface ClusterHealthPanelProps {
  health: ClusterHealth;
  onOpenDetail: (target: DetailTarget) => void;
  onNavigate: (page: AdminPage) => void;
}

function Stat({ label, value, bad }: { label: string; value: string; bad?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-2xs font-medium text-muted">{label}</div>
      <div className={cn('font-mono-gamja text-sm font-semibold tabular-nums', bad ? 'text-danger-strong' : 'text-ink')}>
        {value}
      </div>
    </div>
  );
}

function IssueRow({ issue, onSelect }: { issue: HealthIssue; onSelect: () => void }) {
  const { icon: Icon, className } = SEVERITY_STYLE[issue.severity];
  return (
    <li>
      <button
        type="button"
        onClick={onSelect}
        className="flex w-full items-start gap-2.5 rounded-md px-2 py-1.5 text-left transition-gamja-fast hover:bg-soft"
      >
        <Icon className={cn('mt-0.5 h-3.5 w-3.5 shrink-0', className)} aria-label={issue.severity} />
        <span className="min-w-0 flex-1">
          <span className="block text-xs font-medium text-ink">{issue.title}</span>
          <span className="block text-2xs text-muted">{issue.detail}</span>
        </span>
        <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-subtle" />
      </button>
    </li>
  );
}

/** First thing on the Overview: is the cluster healthy, and if not, what needs attention. */
export function ClusterHealthPanel({ health, onOpenDetail, onNavigate }: ClusterHealthPanelProps) {
  const { level, counts, issues } = health;
  const actionable = issues.filter((i) => i.severity !== 'info').length;
  const style = LEVEL_STYLE[level];
  const LevelIcon = style.icon;
  const visible = issues.slice(0, MAX_VISIBLE_ISSUES);
  const hidden = issues.length - visible.length;

  const select = (issue: HealthIssue) => {
    if (issue.target.kind === 'node') onOpenDetail({ kind: 'node', agent: issue.target.agent });
    else onNavigate('topology');
  };

  return (
    <Card className={cn('border', PANEL_TONE[level])} aria-label="Cluster health">
      <CardContent className="flex flex-col gap-4 p-4 lg:flex-row lg:items-start">
        <div className="flex shrink-0 flex-col gap-3 lg:w-72">
          <div className={cn('flex items-center gap-2 text-base font-semibold', style.className)}>
            <LevelIcon className="h-5 w-5" />
            <span>{style.label(actionable)}</span>
          </div>
          <div className="grid grid-cols-3 gap-3">
            <Stat
              label="Nodes active"
              value={`${counts.nodesActive}/${counts.nodesTotal}`}
              bad={counts.nodesTotal > 0 && counts.nodesActive === 0}
            />
            {counts.controllersTotal > 0 && (
              <Stat
                label="Controllers"
                value={`${counts.controllersReachable}/${counts.controllersTotal}`}
                bad={counts.controllersReachable < counts.quorumSize}
              />
            )}
            {counts.controllersTotal > 0 && (
              <Stat label="Leader" value={counts.hasLeader ? 'Elected' : 'None'} bad={!counts.hasLeader} />
            )}
          </div>
        </div>

        <div className="min-w-0 flex-1">
          {issues.length === 0 ? (
            <p className="py-1 text-xs text-muted">
              All controllers and nodes report healthy; no degraded or fenced replicas.
            </p>
          ) : (
            <ul className="space-y-0.5" aria-label="Health issues">
              {visible.map((issue) => (
                <IssueRow key={issue.id} issue={issue} onSelect={() => select(issue)} />
              ))}
              {hidden > 0 && (
                <li>
                  <button
                    type="button"
                    onClick={() => onNavigate('topology')}
                    className="px-2 py-1 text-xs font-medium text-muted hover:text-ink"
                  >
                    +{hidden} more in Topology
                  </button>
                </li>
              )}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
