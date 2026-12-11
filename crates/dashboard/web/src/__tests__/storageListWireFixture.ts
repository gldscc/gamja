import type { FileListResponse, UserCatalogResponse } from '@/lib/types';

// Wire contract of apps/console/src/console_http/{catalog.rs,storage/mod.rs}:
// both list handlers reject limits outside 1..=64. Keep this independent of
// the frontend page size so an invalid client request fails as it does in Rust.
export function storageListWireResponse(
  init: RequestInit | undefined,
  page: (after: unknown) => UserCatalogResponse | FileListResponse,
): Response {
  if (init?.method !== 'POST' || typeof init.body !== 'string') {
    return Response.json({}, { status: 400 });
  }
  const { limit, after }: { limit?: unknown; after?: unknown } = JSON.parse(init.body);
  if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 64) {
    return Response.json({}, { status: 400 });
  }
  return Response.json(page(after));
}
