import type { AutoRagStatusReply, CreateAutoRagPolicyRequest } from '@/lib/types';

export type AutoRagMode = 'bm25' | 'hybrid';
export type AutoRagModeFilter = 'all' | AutoRagMode;

export interface AutoRagFormState {
  policyId: string;
  sourceBucket: string;
  prefixFilter: string;
  targetTable: string;
  ragMode: AutoRagMode;
  chunkTokens: string;
  chunkOverlap: string;
  embedUrl: string;
  embedModel: string;
  embedDims: string;
  embedKey: string;
  allowLoopback: boolean;
  enabled: boolean;
}

export function createInitialAutoRagForm(
  defaultBucket: string | null,
  availableBuckets: readonly string[],
): AutoRagFormState {
  const baseBucket = defaultBucket ?? availableBuckets[0] ?? '';
  const cleanBucket = baseBucket.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
  return {
    policyId: cleanBucket ? `rag-${cleanBucket}` : 'docs-rag',
    sourceBucket: baseBucket,
    prefixFilter: '',
    targetTable: cleanBucket ? `${cleanBucket.replace(/-/g, '_')}_rag` : 'rag_chunks',
    ragMode: 'bm25',
    chunkTokens: '512',
    chunkOverlap: '64',
    embedUrl: '',
    embedModel: '',
    embedDims: '1536',
    embedKey: '',
    allowLoopback: false,
    enabled: true,
  };
}

export function buildAutoRagPolicyPayload(form: AutoRagFormState): CreateAutoRagPolicyRequest {
  return {
    policy_id: form.policyId.trim(),
    source_bucket: form.sourceBucket.trim(),
    // Object prefixes are literal, including leading and trailing spaces.
    prefix_filter: form.prefixFilter,
    target_table: form.targetTable.trim(),
    chunk_tokens: Math.max(16, Number(form.chunkTokens) || 512),
    chunk_overlap: Math.max(0, Number(form.chunkOverlap) || 0),
    sparse_bm25: true,
    enabled: form.enabled,
    ...(form.ragMode === 'hybrid'
      ? {
          dense_embed: {
            endpoint_url: form.embedUrl.trim(),
            model: form.embedModel.trim(),
            dimensions: Math.max(1, Number(form.embedDims) || 1536),
            ...(form.embedKey.trim() ? { api_key: form.embedKey.trim() } : {}),
            allow_local_loopback: form.allowLoopback,
          },
        }
      : { dense_embed: null }),
  };
}

export function filterAutoRagPolicies(
  items: readonly AutoRagStatusReply[],
  defaultBucket: string | null,
  modeFilter: AutoRagModeFilter,
): AutoRagStatusReply[] {
  return items.filter((item) => {
    if (defaultBucket && item.policy.source_bucket !== defaultBucket) return false;
    const isHybrid = Boolean(item.policy.dense_embed);
    if (modeFilter === 'bm25') return !isHybrid;
    if (modeFilter === 'hybrid') return isHybrid;
    return true;
  });
}
