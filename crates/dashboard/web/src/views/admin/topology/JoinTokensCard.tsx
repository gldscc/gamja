import { CircleX } from 'lucide-react';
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
import { number, utcTimestamp } from '@/lib/format';
import type { ConsoleAdminOp, JoinTokenSummary } from '@/lib/types';

export interface JoinTokensCardProps {
  tokens: JoinTokenSummary[];
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function JoinTokensCard({ tokens, onTriggerAdminOp }: JoinTokensCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(tokens, page, pageSize);

  return (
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
            {paged.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="py-6 text-center text-xs text-subtle">
                  No join tokens issued.
                </TableCell>
              </TableRow>
            ) : (
              paged.rows.map((tok) => (
                <TableRow key={tok.token_id}>
                  <TableCell className="font-code">{tok.token_id}</TableCell>
                  <TableCell className="font-code">{tok.role}</TableCell>
                  <TableCell className="tabular-nums">
                    {number(tok.used_count)} / {number(tok.max_uses)}
                  </TableCell>
                  <TableCell className="tabular-nums text-xs">
                    {utcTimestamp(tok.expires_at_ms)}
                  </TableCell>
                  <TableCell>
                    <StatusLabel state={tok.revoked ? 'disabled' : 'active'} />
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
                     icon={CircleX}>
                      Revoke
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={tokens.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel="Join tokens pagination"
        />
      </div>
    </Card>
  );
}
