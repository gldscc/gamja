import * as React from 'react';
import { Search, ShieldCheck } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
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
import { getAuditLog } from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import type { AuditEntry, ClusterSnapshot } from '@/lib/types';

export function AuditChainTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [auditHeadSeq, setAuditHeadSeq] = React.useState<number>(snapshot.audit_head_seq);
  const [auditHeadHash, setAuditHeadHash] = React.useState<string>(snapshot.audit_head_hash);
  const [auditQuery, setAuditQuery] = React.useState('');
  const [auditOutcome, setAuditOutcome] = React.useState<'all' | 'ok' | 'error'>('all');
  const [auditPage, setAuditPage] = React.useState(1);
  const [auditPageSize, setAuditPageSize] = React.useState(10);

  React.useEffect(() => {
    let active = true;
    void getAuditLog({ after_seq: 0, limit: 200 })
      .then((rep) => {
        if (!active) return;
        setAuditEntries([...(rep.entries ?? [])].reverse());
        setAuditHeadSeq(rep.head_seq);
        if (rep.head_hash) setAuditHeadHash(rep.head_hash);
      })
      .catch(() => {
        // Keep existing snapshot audit head summary if audit endpoint unavailable.
      });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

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
          <ShieldCheck className="h-4 w-4 text-[#0f766e]" />
          <CardTitle>BLAKE3 Tamper-Evident Audit Chain</CardTitle>
          <span className="font-mono-gamja text-xs text-[#595959]">
            Head #{number(auditHeadSeq)} · {auditHeadHash ? `${auditHeadHash.slice(0, 16)}...` : '-'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#666666]" />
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
                <TableCell colSpan={7} className="py-8 text-center text-xs text-[#666666]">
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
                    <StatusPill state={(entry.outcome ?? '').toLowerCase()} />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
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
