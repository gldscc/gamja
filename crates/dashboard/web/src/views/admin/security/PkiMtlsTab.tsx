import * as React from 'react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number, utcTimestamp } from '@/lib/format';
import type { ClusterSnapshot } from '@/lib/types';

export function PkiMtlsTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const [peerPage, setPeerPage] = React.useState(1);
  const [peerPageSize, setPeerPageSize] = React.useState(5);
  const [spiffePage, setSpiffePage] = React.useState(1);
  const [spiffePageSize, setSpiffePageSize] = React.useState(10);

  const pagedPeers = paginateSlice(snapshot.controllers, peerPage, peerPageSize);
  const pagedSpiffe = paginateSlice(snapshot.agents, spiffePage, spiffePageSize);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">P-256 CA SHA-256 Pin</div>
            <div className="mt-1 truncate font-mono-gamja text-sm font-semibold text-[#161616]">
              {snapshot.ca_sha256_pin || '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">Issued mTLS Certs</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
              {number(snapshot.issued_certs_count)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[#595959]">Active Join Tokens</div>
            <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
              {number(snapshot.active_join_tokens)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Controller Quorum & mTLS Peers</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Node ID</TableHead>
                <TableHead>Endpoint</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Durable Order</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedPeers.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-6 text-center text-xs text-[#666666]">
                    No controller peers reported.
                  </TableCell>
                </TableRow>
              ) : (
                pagedPeers.rows.map((peer) => (
                  <TableRow key={peer.node_id}>
                    <TableCell className="font-mono-gamja font-medium">{peer.node_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">{peer.addr}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {peer.is_leader ? 'Leader' : 'Follower'}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {number(peer.durable_order)}
                    </TableCell>
                    <TableCell>
                      <StatusPill state={peer.reachable ? 'ready' : 'unreachable'} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={snapshot.controllers.length}
            page={pagedPeers.window.page}
            pageSize={peerPageSize}
            onPageChange={setPeerPage}
            onPageSizeChange={setPeerPageSize}
            ariaLabel="Controller mTLS peers pagination"
          />
        </div>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>SPIFFE Workload Identities & Node Cert Status</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Node</TableHead>
                <TableHead>SPIFFE Identity</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Last Heartbeat</TableHead>
                <TableHead>State</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedSpiffe.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-6 text-center text-xs text-[#666666]">
                    No node identities registered.
                  </TableCell>
                </TableRow>
              ) : (
                pagedSpiffe.rows.map((agent) => (
                  <TableRow key={agent.node_id}>
                    <TableCell className="font-mono-gamja font-medium">{agent.node_id}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      spiffe://gamja.cluster/{agent.role || 'agent'}/{agent.node_id}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs">{agent.role}</TableCell>
                    <TableCell className="font-mono-gamja text-xs">
                      {utcTimestamp(agent.last_heartbeat_ms)}
                    </TableCell>
                    <TableCell>
                      <StatusPill state={agent.node_state} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={snapshot.agents.length}
            page={pagedSpiffe.window.page}
            pageSize={spiffePageSize}
            onPageChange={setSpiffePage}
            onPageSizeChange={setSpiffePageSize}
            ariaLabel="SPIFFE identities pagination"
          />
        </div>
      </Card>
    </div>
  );
}
