import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react';
import { IconButton } from '@/components/ui/icon-button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

const DEFAULT_PAGE_SIZE_OPTIONS = [5, 10, 25, 50] as const;

export interface PageWindow {
  page: number;
  pages: number;
  start: number;
  end: number;
  total: number;
  pageSize: number;
}

export function computePageWindow(total: number, requested = 1, pageSize = 10): PageWindow {
  const safeSize = Math.max(1, Number.isFinite(pageSize) ? pageSize : 10);
  const pages = Math.max(1, Math.ceil(total / safeSize));
  const page = Math.min(pages, Math.max(1, Number.isSafeInteger(requested) ? requested : 1));
  const start = (page - 1) * safeSize;
  const end = Math.min(start + safeSize, total);
  return { page, pages, start, end, total, pageSize: safeSize };
}

export function paginateSlice<T>(items: readonly T[], page: number, pageSize: number): {
  rows: T[];
  window: PageWindow;
} {
  const window = computePageWindow(items.length, page, pageSize);
  return {
    rows: items.slice(window.start, window.end),
    window,
  };
}

export interface PaginationBarProps {
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  pageSizeOptions?: readonly number[];
  ariaLabel?: string;
  className?: string;
}

export function PaginationBar({
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  ariaLabel = t('pagination.table'),
  className,
}: PaginationBarProps) {
  const win = computePageWindow(total, page, pageSize);
  // Nothing to page through or resize: every row fits even at the smallest page size.
  if (win.pages === 1 && win.total <= Math.min(...pageSizeOptions)) return null;
  const rangeLabel = win.total > 0 ? `${win.start + 1}-${win.end} / ${win.total}` : '0 / 0';

  return (
    <nav
      aria-label={ariaLabel}
      className={cn(
        'flex flex-wrap items-center justify-between gap-3 border-t border-line-soft bg-canvas px-4 py-2.5 text-xs text-muted',
        className,
      )}
    >
      <div className="flex items-center gap-3">
        <span className="font-code tabular-nums text-ink">{rangeLabel}</span>
        <div className="flex items-center gap-1.5">
          <span>{t('pagination.rows')}</span>
          <Select
            tone="light"
            value={String(win.pageSize)}
            onValueChange={(val) => {
              const next = Number(val);
              if (Number.isFinite(next) && next > 0) {
                onPageSizeChange(next);
                onPageChange(1);
              }
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label={t('pagination.rows')}
              className="w-[70px] tabular-nums"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent tone="light">
              {pageSizeOptions.map((opt) => (
                <SelectItem key={opt} value={String(opt)}>
                  {opt}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className="flex items-center gap-1.5">
        <IconButton
          icon={ChevronsLeft}
          label={t('pagination.first')}
          variant="secondary"
          disabled={win.page <= 1}
          onClick={() => onPageChange(1)}
        />
        <IconButton
          icon={ChevronLeft}
          label={t('pagination.prev')}
          variant="secondary"
          disabled={win.page <= 1}
          onClick={() => onPageChange(Math.max(1, win.page - 1))}
        />
        <span className="px-2 tabular-nums text-ink">
          {t('pagination.page_of', { page: win.page, pages: win.pages })}
        </span>
        <IconButton
          icon={ChevronRight}
          label={t('pagination.next')}
          variant="secondary"
          disabled={win.page >= win.pages}
          onClick={() => onPageChange(Math.min(win.pages, win.page + 1))}
        />
        <IconButton
          icon={ChevronsRight}
          label={t('pagination.last')}
          variant="secondary"
          disabled={win.page >= win.pages}
          onClick={() => onPageChange(win.pages)}
        />
      </div>
    </nav>
  );
}
