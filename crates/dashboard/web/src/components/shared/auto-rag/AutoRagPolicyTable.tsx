import { Database, RotateCcw, Trash2 } from 'lucide-react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AutoRagStatusReply, Locale } from '@/lib/types';

export interface AutoRagPolicyTableProps {
  items: readonly AutoRagStatusReply[];
  locale: Locale;
  busy: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  onReplay: (policyId: string) => void;
  onDelete: (policyId: string) => void;
}

export function AutoRagPolicyTable({
  items,
  locale,
  busy,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onReplay,
  onDelete,
}: AutoRagPolicyTableProps) {
  const paged = paginateSlice(items, page, pageSize);

  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('autorag.policy_id', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.bucket', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.table', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.mode', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.indexed', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.cache_hits', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.dlq', undefined, locale)}</TableHead>
            <TableHead className="text-right">Action</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={8} message={t('autorag.empty', undefined, locale)} />
          ) : (
            paged.rows.map((item) => {
              const { policy, stats, dlq_entries } = item;
              const isHybrid = Boolean(policy.dense_embed);
              const dlqTotal = Math.max(stats.dlq_count, dlq_entries.length);
              return (
                <TableRow key={policy.policy_id}>
                  <TableCell>
                    <div className="font-mono-gamja text-xs font-semibold text-[#161616]">
                      {policy.policy_id}
                    </div>
                    {policy.prefix_filter && (
                      <div className="font-mono-gamja text-[11px] text-[#595959]">
                        prefix: {policy.prefix_filter}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#161616]">
                    {policy.source_bucket}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1 font-mono-gamja text-xs text-[#161616]">
                      <Database className="h-3 w-3 text-[#595959]" />
                      <span>{policy.target_table}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <StatusPill
                      state={isHybrid ? 'active' : 'enabled'}
                      label={
                        isHybrid
                          ? t('autorag.mode_hybrid', undefined, locale)
                          : t('autorag.mode_bm25', undefined, locale)
                      }
                    />
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {number(stats.indexed_objects)} obj / {number(stats.indexed_chunks)} chunks
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums text-[#595959]">
                    {number(stats.skipped_unchanged_chunks)} cached
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1.5">
                      <StatusPill
                        state={dlqTotal > 0 ? 'failed' : 'enabled'}
                        label={`${dlqTotal} DLQ`}
                      />
                      {dlqTotal > 0 && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => onReplay(policy.policy_id)}
                          disabled={busy}
                          aria-label={`${t('autorag.replay', undefined, locale)} ${policy.policy_id}`}
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>{t('autorag.replay', undefined, locale)}</span>
                        </Button>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-[#595959] hover:text-[#991b1b]"
                      onClick={() => onDelete(policy.policy_id)}
                      disabled={busy}
                      aria-label={`${t('autorag.delete', undefined, locale)} ${policy.policy_id}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{t('autorag.delete', undefined, locale)}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>

      <PaginationBar
        total={items.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel="Auto-RAG pagination"
      />
    </>
  );
}
