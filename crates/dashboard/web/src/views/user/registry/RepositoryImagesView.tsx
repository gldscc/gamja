import * as React from 'react';
import { ChevronRight, Copy, Layers, RefreshCw, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryQueryResponse } from '@/lib/types';
import { DeleteReferenceDialog } from './DeleteReferenceDialog';

interface RepositoryImagesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedRepo: string;
  mode: 'tags' | 'manifests';
  repoData: RegistryQueryResponse | null;
  repoImagesData: RegistryQueryResponse | null;
  loadingImages: boolean;
  deleteTarget: RegistryImage | null;
  mountOpen: boolean;
  mountTargetRepo: string | null;
  mountTargetRef: string;
  onSelectRepo: (repo: string | null) => void;
  onModeChange: (mode: 'tags' | 'manifests') => void;
  onSelectRef: (ref: string) => void;
  onRefresh: () => Promise<void>;
  onOpenMount: (repo: string, sampleTag: string) => void;
  onMountOpenChange: (open: boolean) => void;
  onSetDeleteTarget: (target: RegistryImage | null) => void;
  onDeleteImage: () => void;
}

export function RepositoryImagesView({
  csrfToken,
  locale,
  selectedRepo,
  mode,
  repoData,
  repoImagesData,
  loadingImages,
  deleteTarget,
  mountOpen,
  mountTargetRepo,
  mountTargetRef,
  onSelectRepo,
  onModeChange,
  onSelectRef,
  onRefresh,
  onOpenMount,
  onMountOpenChange,
  onSetDeleteTarget,
  onDeleteImage,
}: RepositoryImagesViewProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [imagePage, setImagePage] = React.useState(1);
  const [imagePageSize, setImagePageSize] = React.useState(10);

  React.useEffect(() => {
    setImagePage(1);
  }, [selectedRepo, mode, repoImagesData]);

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
            onClick={() => onOpenMount(selectedRepo, sampleTag)}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>{t('projections.mount_action', undefined, locale)}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void onRefresh()}
            disabled={loadingImages}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t('nav.refresh', undefined, locale)}</span>
          </Button>
        </div>
      </div>

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <Tabs value={mode} onValueChange={(v) => onModeChange(v === 'manifests' ? 'manifests' : 'tags')}>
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
                      onClick={() => onSelectRef(img.reference)}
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
                        onClick={() => onSetDeleteTarget(img)}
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
        onMountOpenChange={onMountOpenChange}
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
                    void copy(item.cmd, {
                      onSuccess: () =>
                        toast(`Copied docker ${(item.label ?? '').toLowerCase()} command.`),
                    })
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

      <DeleteReferenceDialog
        selectedRepo={selectedRepo}
        deleteTarget={deleteTarget}
        separator=":"
        locale={locale}
        onClose={() => onSetDeleteTarget(null)}
        onConfirm={onDeleteImage}
      />
    </div>
  );
}
