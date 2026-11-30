import * as React from 'react';
import { StatusPill } from '@/components/admin/StatusPill';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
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
import { byteText, number } from '@/lib/format';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';

interface StorageSpacesSectionProps {
  snapshot: ClusterSnapshot;
  nodeSnap: Snapshot | null;
}

export function StorageSpacesSection({
  snapshot,
  nodeSnap,
}: StorageSpacesSectionProps) {
  const [spaceKind, setSpaceKind] = React.useState<'all' | 'bucket' | 'share' | 'registry'>('all');
  const [spacePage, setSpacePage] = React.useState(1);
  const [spacePageSize, setSpacePageSize] = React.useState(5);

  const spaces = nodeSnap?.storage_usage ?? [];
  const filteredSpaces = React.useMemo(
    () => spaces.filter((sp) => spaceKind === 'all' || sp.kind === spaceKind),
    [spaces, spaceKind],
  );
  const pagedSpaces = paginateSlice(filteredSpaces, spacePage, spacePageSize);
  const usageSummary = nodeSnap?.storage_usage_summary;
  const tm = snapshot.table_telemetry;

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">S3 Buckets</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(usageSummary?.bucket_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">Tables</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(tm?.total_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">CSI Volumes</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(nodeSnap?.volume.committed_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">OCI Registry</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(usageSummary?.registry_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">NFS / WebDAV</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(usageSummary?.share_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-[#595959]">Total Logical</div>
            <div className="mt-1 font-mono-gamja text-base font-semibold tabular-nums">
              {byteText(usageSummary?.total_logical_bytes)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>6-in-1 Storage Spaces</CardTitle>
          <Select
            value={spaceKind}
            onValueChange={(v) => {
              setSpaceKind(v as 'all' | 'bucket' | 'share' | 'registry');
              setSpacePage(1);
            }}
          >
            <SelectTrigger className="w-[160px]" aria-label="Space kind filter">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Kinds</SelectItem>
              <SelectItem value="bucket">S3 Buckets</SelectItem>
              <SelectItem value="share">File Shares</SelectItem>
              <SelectItem value="registry">OCI Registry</SelectItem>
            </SelectContent>
          </Select>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Kind</TableHead>
                <TableHead>Logical</TableHead>
                <TableHead>Stored</TableHead>
                <TableHead>Items</TableHead>
                <TableHead>Mode</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedSpaces.rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-xs text-[#666666]">
                    No storage spaces provisioned.
                  </TableCell>
                </TableRow>
              ) : (
                pagedSpaces.rows.map((sp) => (
                  <TableRow key={`${sp.kind}-${sp.id}`}>
                    <TableCell className="font-mono-gamja font-medium">{sp.name}</TableCell>
                    <TableCell className="font-mono-gamja text-xs uppercase">{sp.kind}</TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {byteText(sp.logical_bytes)}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {byteText(sp.stored_bytes)}
                    </TableCell>
                    <TableCell className="font-mono-gamja tabular-nums">
                      {number(sp.item_count)}
                    </TableCell>
                    <TableCell>
                      <StatusPill
                        state={sp.read_only ? 'cordoned' : 'active'}
                        label={sp.read_only ? 'Read-Only' : 'Read/Write'}
                      />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={filteredSpaces.length}
            page={pagedSpaces.window.page}
            pageSize={spacePageSize}
            onPageChange={setSpacePage}
            onPageSizeChange={setSpacePageSize}
            ariaLabel="Storage spaces pagination"
          />
        </div>
      </Card>
    </>
  );
}
