import * as React from 'react';
import { ChevronRight, Layers, Package, Plus, RefreshCw, Search } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatUsageBytes } from '@/lib/format';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { t } from '@/lib/i18n';
import type { Locale, RegistryQueryResponse, UserUsageResponse } from '@/lib/types';

interface RepositoryListViewProps {
  csrfToken: string;
  locale: Locale;
  repoData: RegistryQueryResponse | null;
  usage: UserUsageResponse | null;
  prefixInput: string;
  loadingRepos: boolean;
  reposError: Error | null;
  reposUpdatedAt: number | null;
  usageError: Error | null;
  createRepoOpen: boolean;
  newRepoName: string;
  busy: boolean;
  mountOpen: boolean;
  mountTargetRepo: string | null;
  mountTargetRef: string;
  onPrefixInputChange: (val: string) => void;
  onSelectRepo: (repo: string | null) => void;
  onLoadRepos: (prefix: string) => Promise<void>;
  onCreateRepoOpenChange: (open: boolean) => void;
  onNewRepoNameChange: (val: string) => void;
  onCreateRepo: (event: React.FormEvent) => void;
  onMountOpenChange: (open: boolean) => void;
  onOpenMount: (repo: string) => void;
}

export function RepositoryListView({
  csrfToken,
  locale,
  repoData,
  usage,
  prefixInput,
  loadingRepos,
  reposError,
  reposUpdatedAt,
  usageError,
  createRepoOpen,
  newRepoName,
  busy,
  mountOpen,
  mountTargetRepo,
  mountTargetRef,
  onPrefixInputChange,
  onSelectRepo,
  onLoadRepos,
  onCreateRepoOpenChange,
  onNewRepoNameChange,
  onCreateRepo,
  onMountOpenChange,
  onOpenMount,
}: RepositoryListViewProps) {
  const [repoPage, setRepoPage] = React.useState(1);
  const [repoPageSize, setRepoPageSize] = React.useState(10);

  const repos = (repoData?.items ?? []).filter((x): x is string => typeof x === 'string');
  const pagedRepos = paginateSlice(repos, repoPage, repoPageSize);

  async function refreshWithReset(prefix: string) {
    setRepoPage(1);
    await onLoadRepos(prefix);
  }

  return (
    <div className="space-y-4">
      {repoData && reposError && (
        <StaleNotice
          error={reposError}
          subject="OCI repositories"
          updatedAt={reposUpdatedAt}
          onRetry={() => void onLoadRepos(prefixInput)}
          retrying={loadingRepos}
        />
      )}
      {usageError && !reposError && (
        <StaleNotice
          error={usageError}
          subject="Registry usage"
          updatedAt={null}
          onRetry={() => void onLoadRepos(prefixInput)}
          retrying={loadingRepos}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>OCI Repositories</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (repoData?.can_catalog === false && prefixInput.trim()) {
                  onSelectRepo(prefixInput.trim());
                } else {
                  void refreshWithReset(prefixInput);
                }
              }}
              className="flex items-center gap-2"
            >
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                <Input
                  value={prefixInput}
                  onChange={(e) => onPrefixInputChange(e.target.value)}
                  placeholder={
                    repoData?.can_catalog === false
                      ? 'Open repository by name...'
                      : 'Filter by prefix...'
                  }
                  className="pl-8 text-xs"
                />
              </div>
              <Button type="submit" variant="secondary" size="sm">
                {repoData?.can_catalog === false ? 'Open' : 'Search'}
              </Button>
            </form>

            {repoData?.can_create && (
              <Button variant="primary" size="sm" onClick={() => onCreateRepoOpenChange(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>{t('user.new_repo', undefined, locale)}</span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void refreshWithReset(prefixInput)}
              disabled={loadingRepos}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t('nav.refresh', undefined, locale)}</span>
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Repository</TableHead>
              <TableHead>Logical Usage</TableHead>
              <TableHead>Endpoint</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {repoData && !repoData.configured ? (
              <TableRow>
                <TableCell colSpan={4} className="py-8 text-center text-xs text-muted">
                  OCI Registry is not configured on this cluster.
                </TableCell>
              </TableRow>
            ) : pagedRepos.rows.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject="OCI repositories"
                loading={loadingRepos}
                error={repoData ? null : reposError}
                emptyMessage="No accessible repositories."
                onRetry={() => void onLoadRepos(prefixInput)}
              />
            ) : (
              pagedRepos.rows.map((repo) => {
                const sp = usage?.spaces.find((u) => u.kind === 'registry' && u.name === repo);
                return (
                  <TableRow key={repo}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectRepo(repo)}
                        className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-ink hover:underline"
                      >
                        <Package className="h-3.5 w-3.5 text-muted" />
                        <span>{repo}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-muted" />
                      </button>
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs text-muted">
                      {repoData?.endpoint || '-'}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => onOpenMount(repo)}
                        aria-label={`Mount repository ${repo}`}
                      >
                        <Layers className="h-3.5 w-3.5" />
                        <span>{t('projections.mount_action', undefined, locale)}</span>
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={repos.length}
          page={pagedRepos.window.page}
          pageSize={repoPageSize}
          onPageChange={setRepoPage}
          onPageSizeChange={setRepoPageSize}
          ariaLabel="Repositories pagination"
        />
      </Card>

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="oci_repository_tag"
        defaultTarget={
          mountTargetRepo
            ? { kind: 'oci_repository_tag', bucketOrRepo: mountTargetRepo, prefixOrRef: mountTargetRef }
            : null
        }
        mountOpen={mountOpen}
        onMountOpenChange={onMountOpenChange}
      />

      <Dialog open={createRepoOpen} onOpenChange={onCreateRepoOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_repo', undefined, locale)}</DialogTitle>
            <DialogDescription>Enter a repository name.</DialogDescription>
          </DialogHeader>
          <form onSubmit={onCreateRepo} className="space-y-3">
            <Input
              value={newRepoName}
              onChange={(e) => onNewRepoNameChange(e.target.value)}
              placeholder="org/app-service"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCreateRepoOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !newRepoName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
