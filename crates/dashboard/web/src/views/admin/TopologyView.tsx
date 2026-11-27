import * as React from 'react';
import { KeyRound, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { loadTopologyExtras } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps, ExtendedErasureStatus } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { byteText, latency, number, percent, utcTimestamp } from '@/lib/format';
import type { AgentCardView, PreflightReport } from '@/lib/types';

function deriveFallbackErasure(agents: AgentCardView[]): ExtendedErasureStatus {
  const healthy = agents.filter((a) => a.node_state === 'active' || a.node_state === 'cordoned').length;
  const devices = agents[0]?.devices.length ?? 0;
  let layout = '1-way single-node';
  let tolerance = 0;
  let hint = 'Add 3+ nodes to unlock ErasurePolicy::Auto RS(2+1)';
  if (healthy >= 16) {
    layout = 'LRC(12+2+2)';
    tolerance = 2;
    hint = 'Maximum LRC(12,2,2) locality protection active';
  } else if (healthy >= 10) {
    layout = 'RS(8+2)';
    tolerance = 2;
    hint = 'Scale to 16 healthy nodes for LRC(12+2+2)';
  } else if (healthy >= 6) {
    layout = 'RS(4+2)';
    tolerance = 2;
    hint = 'Scale to 10 healthy nodes for RS(8+2)';
  } else if (healthy >= 3) {
    layout = 'RS(2+1)';
    tolerance = 1;
    hint = 'Scale to 6 healthy nodes for RS(4+2)';
  } else if (healthy === 2) {
    layout = '2-way synchronous mirror';
    tolerance = 0;
    hint = 'Scale to 3 healthy nodes for RS(2+1)';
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

export function TopologyView({
  snapshot,
  onOpenDetail,
  onTriggerAdminOp,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'nodes' | 'tiers'>('nodes');
  const [query, setQuery] = React.useState('');
  const [zoneFilter, setZoneFilter] = React.useState('all');
  const [stateFilter, setStateFilter] = React.useState('all');
  const [nodePage, setNodePage] = React.useState(1);
  const [nodePageSize, setNodePageSize] = React.useState(10);
  const [tokenPage, setTokenPage] = React.useState(1);
  const [tokenPageSize, setTokenPageSize] = React.useState(5);
  const [groupPage, setGroupPage] = React.useState(1);
  const [groupPageSize, setGroupPageSize] = React.useState(5);

  const [erasure, setErasure] = React.useState<ExtendedErasureStatus | null>(null);
  const [preflight, setPreflight] = React.useState<PreflightReport | null>(null);

  React.useEffect(() => {
    let active = true;
    void loadTopologyExtras().then((res) => {
      if (!active) return;
      if (res.erasure) setErasure(res.erasure);
      if (res.preflight) setPreflight(res.preflight);
    });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

  const zones = React.useMemo(() => {
    const set = new Set<string>();
    for (const a of snapshot.agents) {
      if (a.rack) set.add(a.rack);
    }
    return Array.from(set).sort();
  }, [snapshot.agents]);

  const filteredNodes = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return snapshot.agents.filter((a) => {
      if (zoneFilter !== 'all' && a.rack !== zoneFilter) return false;
      if (stateFilter !== 'all' && a.node_state !== stateFilter) return false;
      if (!q) return true;
      return `${a.node_id ?? ''} ${a.rack ?? ''} ${a.pool_id ?? ''} ${a.rpc_addr ?? ''} ${a.role ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [snapshot.agents, query, zoneFilter, stateFilter]);

  const pagedNodes = paginateSlice(filteredNodes, nodePage, nodePageSize);
  const pagedTokens = paginateSlice(snapshot.join_tokens, tokenPage, tokenPageSize);
  const pagedGroups = paginateSlice(snapshot.replica_groups, groupPage, groupPageSize);

  const resolvedErasure = erasure ?? deriveFallbackErasure(snapshot.agents);
  const primaryNodeId = snapshot.agents[0]?.node_id ?? 'node-1';

  const hotTotalBytes = snapshot.agents.reduce(
    (acc, a) => acc + (a.replication?.local_shard_bytes ?? 0),
    0,
  );
  const totalCommittedBytes = snapshot.agents.reduce((acc, a) => acc + a.disk.committed_bytes, 0);
  const coldTotalBytes = Math.max(0, totalCommittedBytes - hotTotalBytes);
  const hotPct = percent(hotTotalBytes, Math.max(1, totalCommittedBytes));
  const coldPct = Math.max(0, 100 - hotPct);

  const totalStripesHealthy = snapshot.agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_healthy ?? 0),
    0,
  );
  const totalStripesDegraded = snapshot.agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_degraded ?? 0),
    0,
  );
  const totalStripesRepaired = snapshot.agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_repaired ?? 0),
    0,
  );

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'nodes' | 'tiers')}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <TabsList>
          <TabsTrigger value="nodes">Nodes</TabsTrigger>
          <TabsTrigger value="tiers">Tiers & Placement</TabsTrigger>
        </TabsList>

        <Button
          variant="primary"
          size="sm"
          onClick={() =>
            onTriggerAdminOp({
              action: 'join_token_issue',
              role: 'agent',
              ttl_secs: 3600,
              max_uses: 1,
            })
          }
        >
          <KeyRound className="h-3.5 w-3.5" />
          <span>Join Token</span>
        </Button>
      </div>

      <TabsContent value="nodes" className="space-y-4">
        <Card>
          <CardHeader className="flex-wrap">
            <CardTitle>Storage & Compute Nodes</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-52">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#666666]" />
                <Input
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setNodePage(1);
                  }}
                  placeholder="Search nodes..."
                  className="pl-8"
                  aria-label="Search nodes"
                />
              </div>

              <Select
                value={zoneFilter}
                onValueChange={(v) => {
                  setZoneFilter(v);
                  setNodePage(1);
                }}
              >
                <SelectTrigger className="w-[140px]" aria-label="Zone filter">
                  <SelectValue placeholder="All Zones" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Zones</SelectItem>
                  {zones.map((z) => (
                    <SelectItem key={z} value={z}>
                      {z}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <Select
                value={stateFilter}
                onValueChange={(v) => {
                  setStateFilter(v);
                  setNodePage(1);
                }}
              >
                <SelectTrigger className="w-[140px]" aria-label="State filter">
                  <SelectValue placeholder="All States" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All States</SelectItem>
                  <SelectItem value="active">Active</SelectItem>
                  <SelectItem value="degraded">Degraded</SelectItem>
                  <SelectItem value="cordoned">Cordoned</SelectItem>
                  <SelectItem value="draining">Draining</SelectItem>
                  <SelectItem value="maintenance">Maintenance</SelectItem>
                  <SelectItem value="fenced">Fenced</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </CardHeader>

          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Node</TableHead>
                  <TableHead>Zone / Pool</TableHead>
                  <TableHead>State</TableHead>
                  <TableHead>Disk Used</TableHead>
                  <TableHead>RAM Lease</TableHead>
                  <TableHead>p99</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedNodes.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-xs text-[#666666]">
                      No matching nodes found.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedNodes.rows.map((agent) => {
                    const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);
                    const memPct = percent(agent.memory.used_bytes, agent.memory.budget_bytes);
                    const isCordoned = agent.node_state === 'cordoned';
                    return (
                      <TableRow
                        key={agent.node_id}
                        className="cursor-pointer"
                        onClick={() => onOpenDetail({ kind: 'node', agent })}
                      >
                        <TableCell>
                          <div className="font-mono-gamja font-semibold text-[#161616]">
                            {agent.node_id}
                          </div>
                          <div className="font-mono-gamja text-[11px] text-[#595959]">
                            {agent.rpc_addr}
                          </div>
                        </TableCell>
                        <TableCell className="font-mono-gamja text-xs">
                          {agent.rack || '-'} / {agent.pool_id || '-'}
                        </TableCell>
                        <TableCell>
                          <StatusPill state={agent.node_state} />
                        </TableCell>
                        <TableCell className="font-mono-gamja tabular-nums text-xs">
                          {byteText(agent.disk.committed_bytes)} ({number(diskPct, 0)}%)
                        </TableCell>
                        <TableCell className="font-mono-gamja tabular-nums text-xs">
                          {byteText(agent.memory.used_bytes)} ({number(memPct, 0)}%)
                        </TableCell>
                        <TableCell className="font-mono-gamja tabular-nums text-xs">
                          {agent.p99_ms != null ? `${latency(agent.p99_ms)} ms` : '-'}
                        </TableCell>
                        <TableCell className="text-right">
                          <div
                            className="inline-flex items-center gap-1.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() =>
                                onTriggerAdminOp({
                                  action: isCordoned ? 'node_uncordon' : 'node_cordon',
                                  target_node_id: agent.node_id,
                                })
                              }
                            >
                              {isCordoned ? 'Uncordon' : 'Cordon'}
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() =>
                                onTriggerAdminOp({
                                  action: 'node_drain',
                                  target_node_id: agent.node_id,
                                })
                              }
                            >
                              Drain
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={filteredNodes.length}
              page={pagedNodes.window.page}
              pageSize={nodePageSize}
              onPageChange={setNodePage}
              onPageSizeChange={setNodePageSize}
              ariaLabel="Nodes pagination"
            />
          </div>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Active Join Tokens</CardTitle>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Token ID</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Uses</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedTokens.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                      No join tokens issued.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedTokens.rows.map((tok) => (
                    <TableRow key={tok.token_id}>
                      <TableCell className="font-mono-gamja">{tok.token_id}</TableCell>
                      <TableCell className="font-mono-gamja">{tok.role}</TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(tok.used_count)} / {number(tok.max_uses)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {utcTimestamp(tok.expires_at_ms)}
                      </TableCell>
                      <TableCell>
                        <StatusPill state={tok.revoked ? 'disabled' : 'active'} />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={tok.revoked}
                          onClick={() =>
                            onTriggerAdminOp({
                              action: 'join_token_revoke',
                              token_id: tok.token_id,
                            })
                          }
                        >
                          Revoke
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={snapshot.join_tokens.length}
              page={pagedTokens.window.page}
              pageSize={tokenPageSize}
              onPageChange={setTokenPage}
              onPageSizeChange={setTokenPageSize}
              ariaLabel="Join tokens pagination"
            />
          </div>
        </Card>
      </TabsContent>

      <TabsContent value="tiers" className="space-y-4">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>ErasurePolicy::Auto</CardTitle>
              <StatusPill
                state={typeof resolvedErasure.policy === 'string' ? 'auto' : 'manual'}
              />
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
                    {number(resolvedErasure.node_tolerance)} node(s) · Tier 1 {number(resolvedErasure.resolution.tier1_replicas)}x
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
                disabled={snapshot.agents.length === 0}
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
              <svg viewBox="0 0 320 14" className="h-3.5 w-full rounded" role="img" aria-label="Hot and cold tier split">
                <rect x="0" y="0" width="320" height="14" rx="4" fill="#f3f3f3" />
                <rect x="0" y="0" width={(hotPct / 100) * 320} height="14" fill="#161616" />
                <rect x={(hotPct / 100) * 320} y="0" width={(coldPct / 100) * 320} height="14" fill="#0f766e" />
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
                  Healthy {number(totalStripesHealthy)} · Repaired {number(totalStripesRepaired)} · Degraded {number(totalStripesDegraded)}
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={snapshot.agents.length === 0}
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

        <Card>
          <CardHeader>
            <CardTitle>PlacementPolicy & Replica Groups</CardTitle>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Group</TableHead>
                  <TableHead>Leader</TableHead>
                  <TableHead>Term</TableHead>
                  <TableHead>Quorum</TableHead>
                  <TableHead>Erasure Scheme</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedGroups.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-6 text-center text-xs text-[#666666]">
                      No replica groups reported.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedGroups.rows.map((grp) => (
                    <TableRow key={grp.group_id}>
                      <TableCell className="font-mono-gamja font-medium">{grp.group_id}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {grp.leader_node_id || grp.leader_replica || '-'}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(grp.term)}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {grp.members.filter((m) => m.reachable).length} / {number(grp.quorum_size)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {grp.erasure || resolvedErasure.parity_layout}
                      </TableCell>
                      <TableCell>
                        <StatusPill
                          state={grp.sub_quorum_fail_closed ? 'sub_quorum_fail_closed' : 'active'}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!grp.leader_node_id}
                          onClick={() =>
                            grp.leader_node_id &&
                            onTriggerAdminOp({
                              action: 'repl_step_down',
                              target_node_id: grp.leader_node_id,
                              group: grp.group_id,
                              expected_term: grp.term,
                            })
                          }
                        >
                          Step Down
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={snapshot.replica_groups.length}
              page={pagedGroups.window.page}
              pageSize={groupPageSize}
              onPageChange={setGroupPage}
              onPageSizeChange={setGroupPageSize}
              ariaLabel="Replica groups pagination"
            />
          </div>
        </Card>
      </TabsContent>
    </Tabs>
  );
}
