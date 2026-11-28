import * as React from 'react';
import { ChevronRight, Copy, Layers, Package, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { useToast } from '@/components/shared/ToastProvider';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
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
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ApiError, createUserRepository, getRegistry, getUserUsage, registryCommand } from '@/lib/api';
import { byteText, formatUsageBytes } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  Locale,
  RegistryImage,
  RegistryQueryResponse,
  UserUsageResponse,
} from '@/lib/types';

export interface RegistryViewProps {
  csrfToken: string;
  locale: Locale;
  selectedRepo: string | null;
  onSelectRepo: (repo: string | null) => void;
  onReposLoaded?: (repos: string[]) => void;
}

export function RegistryView({
  csrfToken,
  locale,
  selectedRepo,
  onSelectRepo,
  onReposLoaded,
}: RegistryViewProps) {
  const { toast } = useToast();

  // Repositories list state
  const [repoData, setRepoData] = React.useState<RegistryQueryResponse | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [prefixInput, setPrefixInput] = React.useState('');
  const [repoPage, setRepoPage] = React.useState(1);
  const [repoPageSize, setRepoPageSize] = React.useState(10);
  const [loadingRepos, setLoadingRepos] = React.useState(true);

  // Create repository
  const [createRepoOpen, setCreateRepoOpen] = React.useState(false);
  const [newRepoName, setNewRepoName] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  // Selected repository tags/manifests
  const [mode, setMode] = React.useState<'tags' | 'manifests'>('tags');
  const [repoImagesData, setRepoImagesData] = React.useState<RegistryQueryResponse | null>(null);
  const [imagePage, setImagePage] = React.useState(1);
  const [imagePageSize, setImagePageSize] = React.useState(10);
  const [loadingImages, setLoadingImages] = React.useState(false);

  // Selected manifest detail
  const [selectedRef, setSelectedRef] = React.useState<string | null>(null);
  const [manifestData, setManifestData] = React.useState<RegistryQueryResponse | null>(null);
  const [layerPage, setLayerPage] = React.useState(1);
  const [layerPageSize, setLayerPageSize] = React.useState(10);

  // Delete tag/manifest
  const [deleteTarget, setDeleteTarget] = React.useState<RegistryImage | null>(null);

  // Unified projection mount state
  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetRepo, setMountTargetRepo] = React.useState<string | null>(null);
  const [mountTargetRef, setMountTargetRef] = React.useState<string>('latest');

  const loadRepos = React.useCallback(
    async (prefix = '') => {
      setLoadingRepos(true);
      try {
        const [res, usageRes] = await Promise.all([
          getRegistry({ prefix }, { csrf: csrfToken }),
          getUserUsage().catch(() => null),
        ]);
        setRepoData(res);
        setUsage(usageRes);
        setRepoPage(1);
        const repos = (res.items ?? []).filter((x): x is string => typeof x === 'string');
        onReposLoaded?.(repos);
      } catch {
        toast('Failed to load OCI registry.', 'error');
      } finally {
        setLoadingRepos(false);
      }
    },
    [csrfToken, onReposLoaded, toast],
  );

  const loadRepoImages = React.useCallback(
    async (repo: string, viewMode: 'tags' | 'manifests') => {
      setLoadingImages(true);
      try {
        const res = await getRegistry(
          { repository: repo, manifests: viewMode === 'manifests' },
          { csrf: csrfToken },
        );
        setRepoImagesData(res);
        setImagePage(1);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          toast(`Repository ${repo} not found.`, 'error');
        } else {
          toast('Failed to load repository images.', 'error');
        }
        setRepoImagesData(null);
      } finally {
        setLoadingImages(false);
      }
    },
    [csrfToken, toast],
  );

  const loadManifestDetail = React.useCallback(
    async (repo: string, reference: string) => {
      setLoadingImages(true);
      try {
        const res = await getRegistry({ repository: repo, reference }, { csrf: csrfToken });
        setManifestData(res);
        setLayerPage(1);
      } catch {
        toast('Failed to load manifest details.', 'error');
        setManifestData(null);
      } finally {
        setLoadingImages(false);
      }
    },
    [csrfToken, toast],
  );

  React.useEffect(() => {
    void loadRepos('');
  }, [loadRepos]);

  React.useEffect(() => {
    setSelectedRef(null);
    setManifestData(null);
    if (selectedRepo) {
      void loadRepoImages(selectedRepo, mode);
    } else {
      setRepoImagesData(null);
    }
  }, [selectedRepo, mode, loadRepoImages]);

  React.useEffect(() => {
    if (selectedRepo && selectedRef) {
      void loadManifestDetail(selectedRepo, selectedRef);
    }
  }, [selectedRepo, selectedRef, loadManifestDetail]);

  async function handleCreateRepo(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newRepoName.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    try {
      await createUserRepository(trimmed, csrfToken);
      setCreateRepoOpen(false);
      setNewRepoName('');
      toast(`Repository ${trimmed} created.`, 'success');
      await loadRepos(prefixInput);
    } catch {
      toast('Failed to create repository.', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteImage() {
    if (!selectedRepo || !deleteTarget || busy) return;
    setBusy(true);
    try {
      await registryCommand(
        {
          operation: 'delete',
          repository: selectedRepo,
          reference: deleteTarget.reference,
          revision: deleteTarget.revision,
        },
        csrfToken,
      );
      toast(`Deleted ${deleteTarget.reference}.`, 'success');
      setDeleteTarget(null);
      if (selectedRef) {
        setSelectedRef(null);
      }
      await loadRepoImages(selectedRepo, mode);
    } catch {
      toast('Failed to delete image reference.', 'error');
    } finally {
      setBusy(false);
    }
  }

  // Repository list
  if (!selectedRepo) {
    const repos = (repoData?.items ?? []).filter((x): x is string => typeof x === 'string');
    const pagedRepos = paginateSlice(repos, repoPage, repoPageSize);

    return (
      <div className="space-y-4">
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
                    void loadRepos(prefixInput);
                  }
                }}
                className="flex items-center gap-2"
              >
                <div className="relative w-56">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#595959]" />
                  <Input
                    value={prefixInput}
                    onChange={(e) => setPrefixInput(e.target.value)}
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
                <Button variant="primary" size="sm" onClick={() => setCreateRepoOpen(true)}>
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t('user.new_repo', undefined, locale)}</span>
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadRepos(prefixInput)}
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
                  <TableCell colSpan={4} className="py-8 text-center text-xs text-[#595959]">
                    OCI Registry is not configured on this cluster.
                  </TableCell>
                </TableRow>
              ) : pagedRepos.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-xs text-[#595959]">
                    {loadingRepos ? 'Loading repositories...' : 'No accessible repositories.'}
                  </TableCell>
                </TableRow>
              ) : (
                pagedRepos.rows.map((repo) => {
                  const sp = usage?.spaces.find((u) => u.kind === 'registry' && u.name === repo);
                  return (
                    <TableRow key={repo}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => onSelectRepo(repo)}
                          className="inline-flex items-center gap-2 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                        >
                          <Package className="h-3.5 w-3.5 text-[#595959]" />
                          <span>{repo}</span>
                          <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                        </button>
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs tabular-nums">
                        {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs text-[#595959]">
                        {repoData?.endpoint || '-'}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            setMountTargetRepo(repo);
                            setMountTargetRef('latest');
                            setMountOpen(true);
                          }}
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
          onMountOpenChange={setMountOpen}
        />

        <Dialog open={createRepoOpen} onOpenChange={setCreateRepoOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('user.new_repo', undefined, locale)}</DialogTitle>
              <DialogDescription>Enter a repository name.</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreateRepo} className="space-y-3">
              <Input
                value={newRepoName}
                onChange={(e) => setNewRepoName(e.target.value)}
                placeholder="org/app-service"
                required
                autoComplete="off"
              />
              <DialogFooter>
                <Button variant="secondary" onClick={() => setCreateRepoOpen(false)}>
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

  // Manifest detail view
  if (selectedRef && manifestData?.manifest) {
    const m = manifestData.manifest;
    const pagedLayers = paginateSlice(m.layers, layerPage, layerPageSize);

    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs">
            <Button variant="secondary" size="sm" onClick={() => onSelectRepo(null)}>
              {t('user.registry', undefined, locale)}
            </Button>
            <span className="text-[#595959]">/</span>
            <Button variant="secondary" size="sm" onClick={() => setSelectedRef(null)}>
              {selectedRepo}
            </Button>
            <span className="text-[#595959]">/</span>
            <span className="font-mono-gamja font-semibold text-[#161616]">{selectedRef}</span>
          </div>
          {manifestData.can_delete && (
            <Button
              variant="danger"
              size="sm"
              onClick={() => setDeleteTarget(m.image)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Delete</span>
            </Button>
          )}
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Image Manifest</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
            <div>
              <div className="text-[#595959]">Digest</div>
              <div className="mt-0.5 break-all font-mono-gamja text-[#161616]">{m.image.digest}</div>
            </div>
            <div>
              <div className="text-[#595959]">Media Type</div>
              <div className="mt-0.5 font-mono-gamja text-[#161616]">{m.image.media_type}</div>
            </div>
            <div>
              <div className="text-[#595959]">Image Size / Manifest Size</div>
              <div className="mt-0.5 font-mono-gamja tabular-nums text-[#161616]">
                {m.image_bytes != null ? byteText(m.image_bytes) : '-'} / {byteText(m.image.manifest_bytes)}
              </div>
            </div>
            <div>
              <div className="text-[#595959]">Created</div>
              <div className="mt-0.5 font-mono-gamja text-[#161616]">{m.created || '-'}</div>
            </div>
          </CardContent>
        </Card>

        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle>Layers ({m.layers.length})</CardTitle>
          </CardHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Digest</TableHead>
                <TableHead>Size</TableHead>
                <TableHead>Media Type</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedLayers.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={3} className="py-6 text-center text-xs text-[#595959]">
                    No layers listed.
                  </TableCell>
                </TableRow>
              ) : (
                pagedLayers.rows.map((layer) => (
                  <TableRow key={layer.digest}>
                    <TableCell className="font-mono-gamja text-xs">{layer.digest}</TableCell>
                    <TableCell className="font-mono-gamja text-xs tabular-nums">
                      {byteText(layer.size)}
                    </TableCell>
                    <TableCell className="font-mono-gamja text-xs text-[#595959]">
                      {layer.media_type}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={m.layers.length}
            page={pagedLayers.window.page}
            pageSize={layerPageSize}
            onPageChange={setLayerPage}
            onPageSizeChange={setLayerPageSize}
            ariaLabel="Layers pagination"
          />
        </Card>

        <AlertDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(open) => {
            if (!open) setDeleteTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete reference</AlertDialogTitle>
              <AlertDialogDescription>
                Delete {selectedRepo}@{deleteTarget?.reference}?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
              <AlertDialogAction variant="danger" onClick={() => void handleDeleteImage()}>
                {t('user.delete', undefined, locale)}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    );
  }

  // Tags & Manifests list view
  const images = (repoImagesData?.items ?? []).filter(
    (x): x is RegistryImage => typeof x === 'object' && x !== null && 'reference' in x,
  );
  const pagedImages = paginateSlice(images, imagePage, imagePageSize);
  const registryHost = (repoImagesData?.endpoint || repoData?.endpoint || 'registry.local').replace(
    /^https?:\/\//,
    '',
  );
  const sampleTag = images[0]?.reference || 'latest';
  const dockerLoginCmd = `echo "$OIDC_TOKEN" | docker login '${registryHost}' -u oauth2 --password-stdin`;
  const dockerPullCmd = `docker pull '${registryHost}/${selectedRepo}:${sampleTag}'`;
  const dockerPushCmd = `docker push '${registryHost}/${selectedRepo}:${sampleTag}'`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectRepo(null)}>
            {t('user.registry', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <span className="font-mono-gamja font-semibold text-[#161616]">{selectedRepo}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setMountTargetRepo(selectedRepo);
              setMountTargetRef(sampleTag);
              setMountOpen(true);
            }}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>{t('projections.mount_action', undefined, locale)}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void loadRepoImages(selectedRepo, mode)}
            disabled={loadingImages}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </div>

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <Tabs value={mode} onValueChange={(v) => setMode(v === 'manifests' ? 'manifests' : 'tags')}>
            <TabsList>
              <TabsTrigger value="tags">Tags</TabsTrigger>
              <TabsTrigger value="manifests">Manifests</TabsTrigger>
            </TabsList>
          </Tabs>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Reference</TableHead>
              <TableHead>Digest</TableHead>
              <TableHead>Media Type</TableHead>
              <TableHead>Manifest Size</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedImages.rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-xs text-[#595959]">
                  {loadingImages ? 'Loading images...' : 'No tags or manifests found.'}
                </TableCell>
              </TableRow>
            ) : (
              pagedImages.rows.map((img) => (
                <TableRow key={`${img.reference}-${img.digest}`}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => setSelectedRef(img.reference)}
                      className="inline-flex items-center gap-1.5 font-mono-gamja text-xs font-medium text-[#161616] hover:underline"
                    >
                      <span>{img.reference}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-[#595959]" />
                    </button>
                  </TableCell>
                  <TableCell className="max-w-[200px] truncate font-mono-gamja text-xs text-[#595959]">
                    {img.digest}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs text-[#595959]">
                    {img.media_type}
                  </TableCell>
                  <TableCell className="font-mono-gamja text-xs tabular-nums">
                    {byteText(img.manifest_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    {repoImagesData?.can_delete && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-[#595959] hover:text-[#991b1b]"
                        onClick={() => setDeleteTarget(img)}
                        aria-label={`Delete ${img.reference}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={images.length}
          page={pagedImages.window.page}
          pageSize={imagePageSize}
          onPageChange={setImagePage}
          onPageSizeChange={setImagePageSize}
          ariaLabel="Registry images pagination"
        />
      </Card>

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="oci_repository_tag"
        defaultTarget={{
          kind: 'oci_repository_tag',
          bucketOrRepo: mountTargetRepo ?? selectedRepo,
          prefixOrRef: mountTargetRef || sampleTag,
        }}
        mountOpen={mountOpen}
        onMountOpenChange={setMountOpen}
      />

      <Card>
        <CardHeader>
          <CardTitle>Docker CLI Snippets</CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {[
            { label: 'Login', cmd: dockerLoginCmd },
            { label: 'Pull', cmd: dockerPullCmd },
            { label: 'Push', cmd: dockerPushCmd },
          ].map((item) => (
            <div
              key={item.label}
              className="flex flex-col justify-between gap-2 rounded-lg border border-[#efefef] bg-[#fafafa] p-3"
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-[#595959]">{item.label}</span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void navigator.clipboard
                      .writeText(item.cmd)
                      .then(() => toast(`Copied docker ${(item.label ?? '').toLowerCase()} command.`))
                  }
                >
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy</span>
                </Button>
              </div>
              <pre className="overflow-x-auto font-mono-gamja text-[11px] text-[#161616]">
                {item.cmd}
              </pre>
            </div>
          ))}
        </CardContent>
      </Card>

      <AlertDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete reference</AlertDialogTitle>
            <AlertDialogDescription>
              Delete {selectedRepo}:{deleteTarget?.reference}?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteImage()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
