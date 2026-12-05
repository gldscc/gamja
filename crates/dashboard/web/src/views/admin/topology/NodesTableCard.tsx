import { t } from '@/lib/i18n';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { ArrowDownToLine, Ban, CircleCheck, Search } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import { byteText, latency, number, percent } from '@/lib/format';
import type { AgentCardView, ConsoleAdminOp } from '@/lib/types';

export interface NodesTableCardProps {
  agents: AgentCardView[];
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function NodesTableCard({
  agents,
  onOpenDetail,
  onTriggerAdminOp,
}: NodesTableCardProps) {
  const [query, setQuery] = React.useState('');
  const [zoneFilter, setZoneFilter] = React.useState('all');
  const [stateFilter, setStateFilter] = React.useState('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const zones = React.useMemo(() => {
    const set = new Set<string>();
    for (const a of agents) {
      if (a.rack) set.add(a.rack);
    }
    return Array.from(set).sort();
  }, [agents]);

  const filteredNodes = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents.filter((a) => {
      if (zoneFilter !== 'all' && a.rack !== zoneFilter) return false;
      if (stateFilter !== 'all' && a.node_state !== stateFilter) return false;
      if (!q) return true;
      return `${a.node_id ?? ''} ${a.rack ?? ''} ${a.pool_id ?? ''} ${a.rpc_addr ?? ''} ${a.role ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [agents, query, zoneFilter, stateFilter]);

  const paged = paginateSlice(filteredNodes, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>Storage & Compute Nodes</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-subtle" />
            <Input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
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
              setPage(1);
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
              setPage(1);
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
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-8 text-center text-xs text-subtle">
                  No matching nodes found.
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((agent) => {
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
                      <div className="font-code font-semibold text-ink">
                        {agent.node_id}
                      </div>
                      <div className="font-code text-2xs text-muted">
                        {agent.rpc_addr}
                      </div>
                    </TableCell>
                    <TableCell className="font-code text-xs">
                      {agent.rack || '-'} / {agent.pool_id || '-'}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={agent.node_state} />
                    </TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {byteText(agent.disk.committed_bytes)} ({number(diskPct, 0)}%)
                    </TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {byteText(agent.memory.used_bytes)} ({number(memPct, 0)}%)
                    </TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {agent.p99_ms != null ? `${latency(agent.p99_ms)} ms` : '-'}
                    </TableCell>
                    <TableCell className="text-right">
                      <div
                        className="inline-flex items-center gap-1.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <RowActions
                          rowLabel={agent.node_id}
                          inline={[
                            {
                              label: t(isCordoned ? 'op.uncordon' : 'op.cordon'),
                              icon: isCordoned ? CircleCheck : Ban,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: isCordoned ? 'node_uncordon' : 'node_cordon',
                                  target_node_id: agent.node_id,
                                }),
                            },
                          ]}
                          menu={[
                            {
                              label: t('op.drain_node'),
                              icon: ArrowDownToLine,
                              danger: true,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: 'node_drain',
                                  target_node_id: agent.node_id,
                                }),
                            },
                          ]}
                        />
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
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Nodes pagination"
        />
      </div>
    </Card>
  );
}
