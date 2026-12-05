import { t } from '@/lib/i18n';
import type { ExtendedErasureStatus } from '@/components/admin/types';
import type { AgentCardView } from '@/lib/types';

export function deriveFallbackErasure(agents: AgentCardView[]): ExtendedErasureStatus {
  const healthy = agents.filter(
    (a) => a.node_state === 'active' || a.node_state === 'cordoned',
  ).length;
  const devices = agents[0]?.devices.length ?? 0;
  let layout = '1-way single-node';
  let tolerance = 0;
  let hint = t('topology.hint_add_nodes');
  if (healthy >= 16) {
    layout = 'LRC(12+2+2)';
    tolerance = 2;
    hint = t('topology.hint_max_lrc');
  } else if (healthy >= 10) {
    layout = 'RS(8+2)';
    tolerance = 2;
    hint = t('topology.hint_scale_16');
  } else if (healthy >= 6) {
    layout = 'RS(4+2)';
    tolerance = 2;
    hint = t('topology.hint_scale_10');
  } else if (healthy >= 3) {
    layout = 'RS(2+1)';
    tolerance = 1;
    hint = t('topology.hint_scale_6');
  } else if (healthy === 2) {
    layout = '2-way synchronous mirror';
    tolerance = 0;
    hint = t('topology.hint_scale_3');
  } else if (healthy === 1 && devices >= 4) {
    layout = devices >= 6 ? 'RS(4+2) single-node disk EC' : 'RS(2+1) single-node disk EC';
    tolerance = devices >= 6 ? 2 : 1;
  }
  return {
    policy: 'auto',
    healthy_nodes: healthy,
    parity_layout: layout,
    node_tolerance: tolerance,
    active_policy_id: 'default',
    resolution: {
      tier1_replicas: Math.min(3, Math.max(1, healthy)),
      tier2_scheme: healthy >= 3 ? layout : null,
      single_node_disk_ec: healthy === 1 && devices >= 4,
      upgrade_blocked_reason: null,
      next_upgrade_hint: hint,
    },
  };
}
