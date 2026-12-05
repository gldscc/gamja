import type { AgentCardView, ClusterSnapshot } from '@/lib/types';

export type HealthSeverity = 'critical' | 'warning' | 'info';
export type HealthLevel = 'healthy' | 'warning' | 'critical';

/** Where an operator goes to act on an issue. */
export type HealthIssueTarget = { kind: 'node'; agent: AgentCardView } | { kind: 'topology' };

export interface HealthIssue {
  id: string;
  severity: HealthSeverity;
  title: string;
  detail: string;
  target: HealthIssueTarget;
}

export interface ClusterHealth {
  level: HealthLevel;
  counts: {
    nodesActive: number;
    nodesTotal: number;
    controllersReachable: number;
    controllersTotal: number;
    quorumSize: number;
    hasLeader: boolean;
  };
  /** Sorted critical → warning → info, then by title. */
  issues: HealthIssue[];
}

/** A node whose last heartbeat trails the snapshot by more than this is flagged. */
export const STALE_HEARTBEAT_MS = 30_000;

const SEVERITY_RANK: Record<HealthSeverity, number> = { critical: 0, warning: 1, info: 2 };

function controllerIssues(snapshot: ClusterSnapshot): HealthIssue[] {
  const controllers = snapshot.controllers;
  if (controllers.length === 0) return [];
  const issues: HealthIssue[] = [];
  const reachable = controllers.filter((c) => c.reachable).length;
  const topology = { kind: 'topology' } as const;

  if (reachable < snapshot.quorum_size) {
    issues.push({
      id: 'controllers:quorum',
      severity: 'critical',
      title: 'Controller quorum lost',
      detail: `${reachable} of ${controllers.length} controllers reachable; quorum needs ${snapshot.quorum_size}.`,
      target: topology,
    });
  } else if (reachable < controllers.length) {
    for (const c of controllers.filter((peer) => !peer.reachable)) {
      issues.push({
        id: `controller:${c.node_id}`,
        severity: 'warning',
        title: `Controller ${c.node_id} unreachable`,
        detail: `${c.addr} is not responding; quorum is still held.`,
        target: topology,
      });
    }
  }
  if (!controllers.some((c) => c.is_leader && c.reachable)) {
    issues.push({
      id: 'controllers:leader',
      severity: 'critical',
      title: 'No controller leader',
      detail: 'Control-plane writes are blocked until a leader is elected.',
      target: topology,
    });
  }
  return issues;
}

function nodeStateIssue(agent: AgentCardView): HealthIssue | null {
  const target = { kind: 'node', agent } as const;
  const id = `node:${agent.node_id}:state`;
  switch (agent.node_state) {
    case 'fenced':
      return { id, severity: 'critical', title: `Node ${agent.node_id} fenced`, detail: 'The node is isolated and serves no I/O.', target };
    case 'degraded':
      return { id, severity: 'warning', title: `Node ${agent.node_id} degraded`, detail: 'The node reports reduced health.', target };
    case 'cordoned':
    case 'draining':
    case 'maintenance':
      return {
        id,
        severity: 'info',
        title: `Node ${agent.node_id} ${agent.node_state}`,
        detail: 'Taken out of placement by an operator.',
        target,
      };
    default:
      return null;
  }
}

function nodeIssues(snapshot: ClusterSnapshot): HealthIssue[] {
  const issues: HealthIssue[] = [];
  for (const agent of snapshot.agents) {
    const target = { kind: 'node', agent } as const;
    const stateIssue = nodeStateIssue(agent);
    if (stateIssue) issues.push(stateIssue);

    const lagMs = snapshot.captured_at_ms - agent.last_heartbeat_ms;
    if (agent.last_heartbeat_ms > 0 && lagMs > STALE_HEARTBEAT_MS) {
      issues.push({
        id: `node:${agent.node_id}:heartbeat`,
        severity: 'warning',
        title: `Node ${agent.node_id} heartbeat stale`,
        detail: `No heartbeat for ${Math.round(lagMs / 1000)}s.`,
        target,
      });
    }

    const repl = agent.replication;
    if (!repl) continue;
    if (repl.fenced) {
      issues.push({
        id: `node:${agent.node_id}:replica-fenced`,
        severity: 'critical',
        title: `Replica on ${agent.node_id} fenced`,
        detail: `Writer fenced at term ${repl.term}${repl.group ? ` in group ${repl.group}` : ''}.`,
        target,
      });
    }
    const reconcile = repl.last_reconcile;
    if (reconcile?.stripes_unrecoverable) {
      issues.push({
        id: `node:${agent.node_id}:unrecoverable`,
        severity: 'critical',
        title: `Unrecoverable stripes on ${agent.node_id}`,
        detail: `${reconcile.stripes_unrecoverable} stripes cannot be rebuilt from surviving shards.`,
        target,
      });
    }
    if (reconcile && reconcile.stripes_degraded > 0) {
      issues.push({
        id: `node:${agent.node_id}:degraded-stripes`,
        severity: 'warning',
        title: `Degraded stripes on ${agent.node_id}`,
        detail: `${reconcile.stripes_degraded} stripes are below full redundancy.`,
        target,
      });
    }
    if (reconcile?.brake_triggered) {
      const brake = reconcile.brake_triggered;
      issues.push({
        id: `node:${agent.node_id}:brake`,
        severity: 'warning',
        title: `Self-healing throttled on ${agent.node_id}`,
        detail: typeof brake === 'string' ? brake : brake.reason,
        target,
      });
    }
  }
  return issues;
}

function replicaGroupIssues(snapshot: ClusterSnapshot): HealthIssue[] {
  return snapshot.replica_groups
    .filter((g) => g.sub_quorum_fail_closed)
    .map((g) => ({
      id: `group:${g.group_id}:sub-quorum`,
      severity: 'critical' as const,
      title: `Replica group ${g.group_id} below quorum`,
      detail: 'Writes to this group are refused (fail-closed).',
      target: { kind: 'topology' } as const,
    }));
}

/** Pure health summary derived from the cluster snapshot; no backend health API involved. */
export function computeClusterHealth(snapshot: ClusterSnapshot): ClusterHealth {
  const issues = [...controllerIssues(snapshot), ...replicaGroupIssues(snapshot), ...nodeIssues(snapshot)].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.title.localeCompare(b.title),
  );
  const level: HealthLevel = issues.some((i) => i.severity === 'critical')
    ? 'critical'
    : issues.some((i) => i.severity === 'warning')
      ? 'warning'
      : 'healthy';

  return {
    level,
    counts: {
      nodesActive: snapshot.agents.filter((a) => a.node_state === 'active').length,
      nodesTotal: snapshot.agents.length,
      controllersReachable: snapshot.controllers.filter((c) => c.reachable).length,
      controllersTotal: snapshot.controllers.length,
      quorumSize: snapshot.quorum_size,
      hasLeader: snapshot.controllers.some((c) => c.is_leader && c.reachable),
    },
    issues,
  };
}
