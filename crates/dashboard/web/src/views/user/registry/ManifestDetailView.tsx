import * as React from 'react';
import { Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryManifestDetail } from '@/lib/types';
import { DeleteReferenceDialog } from './DeleteReferenceDialog';

interface ManifestDetailViewProps {
  locale: Locale;
  selectedRepo: string;
  selectedRef: string;
  manifest: RegistryManifestDetail;
  canDelete: boolean;
  deleteTarget: RegistryImage | null;
  onSelectRepo: (repo: string | null) => void;
  onBackToRepo: () => void;
  onSetDeleteTarget: (target: RegistryImage | null) => void;
  onDeleteImage: () => void;
}

export function ManifestDetailView({
  locale,
  selectedRepo,
  selectedRef,
  manifest: m,
  canDelete,
  deleteTarget,
  onSelectRepo,
  onBackToRepo,
  onSetDeleteTarget,
  onDeleteImage,
}: ManifestDetailViewProps) {
  const [layerPage, setLayerPage] = React.useState(1);
  const [layerPageSize, setLayerPageSize] = React.useState(10);

  React.useEffect(() => {
    setLayerPage(1);
  }, [selectedRepo, selectedRef]);

  const pagedLayers = paginateSlice(m.layers, layerPage, layerPageSize);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          <Button variant="secondary" size="sm" onClick={() => onSelectRepo(null)}>
            {t('user.registry', undefined, locale)}
          </Button>
          <span className="text-[#595959]">/</span>
          <Button variant="secondary" size="sm" onClick={onBackToRepo}>
            {selectedRepo}
          </Button>
          <span className="text-[#595959]">/</span>
          <span className="font-mono-gamja font-semibold text-[#161616]">{selectedRef}</span>
        </div>
        {canDelete && (
          <Button
            variant="danger"
            size="sm"
            onClick={() => onSetDeleteTarget(m.image)}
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

      <DeleteReferenceDialog
        selectedRepo={selectedRepo}
        deleteTarget={deleteTarget}
        separator="@"
        locale={locale}
        onClose={() => onSetDeleteTarget(null)}
        onConfirm={onDeleteImage}
      />
    </div>
  );
}
