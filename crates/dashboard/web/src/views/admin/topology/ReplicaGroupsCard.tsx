import { CircleArrowDown } from 'lucide-react';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import type { ConsoleAdminOp, ReplicaGroupView } from '@/lib/types';

export interface ReplicaGroupsCardProps {
  groups: ReplicaGroupView[];
  defaultErasureLayout: string;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ReplicaGroupsCard({
  groups,
  defaultErasureLayout,
  onTriggerAdminOp,
}: ReplicaGroupsCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(groups, page, pageSize);

  return (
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
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-6 text-center text-xs text-subtle">
                  No replica groups reported.
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((grp) => (
                <TableRow key={grp.group_id}>
                  <TableCell className="font-code font-medium">{grp.group_id}</TableCell>
                  <TableCell className="font-code text-xs">
                    {grp.leader_node_id || grp.leader_replica || '-'}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {number(grp.term)}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {grp.members.filter((m) => m.reachable).length} / {number(grp.quorum_size)}
                  </TableCell>
                  <TableCell className="font-code text-xs">
                    {grp.erasure || defaultErasureLayout}
                  </TableCell>
                  <TableCell>
                    <StatusLabel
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
                     icon={CircleArrowDown}>
                      Step Down
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={groups.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Replica groups pagination"
        />
      </div>
    </Card>
  );
}
