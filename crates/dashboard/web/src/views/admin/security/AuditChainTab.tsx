import * as React from 'react';
import { Search, ShieldCheck } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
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
import { StaleNotice } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { getAuditLog } from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import type { ClusterSnapshot } from '@/lib/types';

export function AuditChainTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const audit = useResource(
    () => getAuditLog({ after_seq: 0, limit: 200 }),
    [snapshot.captured_at_ms],
  );
  const auditEntries = React.useMemo(
    () => [...(audit.data?.entries ?? [])].reverse(),
    [audit.data],
  );
  // Fall back to the cluster snapshot's audit head while the audit log is unavailable.
  const auditHeadSeq = audit.data?.head_seq ?? snapshot.audit_head_seq;
  const auditHeadHash = audit.data?.head_hash || snapshot.audit_head_hash;
  const [auditQuery, setAuditQuery] = React.useState('');
  const [auditOutcome, setAuditOutcome] = React.useState<'all' | 'ok' | 'error'>('all');
  const [auditPage, setAuditPage] = React.useState(1);
  const [auditPageSize, setAuditPageSize] = React.useState(10);

  const filteredAudit = React.useMemo(() => {
    const q = auditQuery.trim().toLowerCase();
    return auditEntries.filter((entry) => {
      const normalizedOutcome = (entry.outcome ?? '').toLowerCase();
      if (auditOutcome === 'ok' && normalizedOutcome !== 'ok' && normalizedOutcome !== 'success') {
        return false;
      }
      if (auditOutcome === 'error' && (normalizedOutcome === 'ok' || normalizedOutcome === 'success')) {
        return false;
      }
      if (!q) return true;
      return `${entry.actor ?? ''} ${entry.action ?? ''} ${entry.target ?? ''} ${entry.outcome ?? ''} ${entry.detail ?? ''} ${entry.entry_hash ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [auditEntries, auditQuery, auditOutcome]);

  const pagedAudit = paginateSlice(filteredAudit, auditPage, auditPageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="h-4 w-4 text-accent" />
          <CardTitle>BLAKE3 Tamper-Evident Audit Chain</CardTitle>
          <span className="font-mono-gamja text-xs text-muted">
            Head #{number(auditHeadSeq)} · {auditHeadHash ? `${auditHeadHash.slice(0, 16)}...` : '-'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-subtle" />
            <Input
              value={auditQuery}
              onChange={(e) => {
                setAuditQuery(e.target.value);
                setAuditPage(1);
              }}
              placeholder="Filter audit log..."
              className="pl-8"
              aria-label="Filter audit log"
            />
          </div>

          <Select
            value={auditOutcome}
            onValueChange={(v) => {
              setAuditOutcome(v as 'all' | 'ok' | 'error');
              setAuditPage(1);
            }}
          >
            <SelectTrigger className="w-[140px]" aria-label="Audit outcome filter">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Outcomes</SelectItem>
              <SelectItem value="ok">OK</SelectItem>
              <SelectItem value="error">Error</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      {audit.error && (
        <StaleNotice
          error={audit.error}
          subject="Audit log"
          updatedAt={audit.updatedAt}
          onRetry={() => void audit.reload()}
          retrying={audit.refreshing}
          className="m-4 mb-0"
        />
      )}

      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Seq</TableHead>
              <TableHead>Timestamp</TableHead>
              <TableHead>Actor</TableHead>
              <TableHead>Action</TableHead>
              <TableHead>Target</TableHead>
              <TableHead>Outcome</TableHead>
              <TableHead>Entry Hash</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedAudit.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-8 text-center text-xs text-subtle">
                  No audit entries match the current filter.
                </TableCell>
              </TableRow>
            ) : (
              pagedAudit.rows.map((entry) => (
                <TableRow key={entry.seq}>
                  <TableCell className="font-mono-gamja tabular-nums">#{entry.seq}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {utcTimestamp(entry.timestamp_ms)}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs">
                    {entry.actor ?? '-'} ({entry.actor_role ?? '-'})
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs">{entry.action ?? '-'}</TableCell>
                  <TableCell className="font-mono-gamja text-xs">{entry.target ?? '-'}</TableCell>
                  <TableCell>
                    <StatusLabel state={(entry.outcome ?? '').toLowerCase()} />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-muted">
                    {entry.entry_hash ? `${entry.entry_hash.slice(0, 16)}...` : '-'}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={filteredAudit.length}
          page={pagedAudit.window.page}
          pageSize={auditPageSize}
          onPageChange={setAuditPage}
          onPageSizeChange={setAuditPageSize}
          ariaLabel="Audit log pagination"
        />
      </div>
    </Card>
  );
}
