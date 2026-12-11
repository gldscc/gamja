//! Bounded three-set branch delta collector (`overlay ∪ main drift`) and snapshot-keyed cache.

use super::{BranchSearchBudget, BranchSearchTooLarge};
use crate::{
    engine::{
        branch_view::TableBranchViewExt,
        hybrid::{
            cache::CachedPayloadIndex,
            codec::{SparseDocRecord, extract_payload_attrs},
        },
    },
    keys,
};
use branch::{HistoryIter, RangeScanner, ScanRange, View};
use contracts::{
    branch::BranchId,
    slab::SlabPort,
    table::{
        AttributeValue, Item, MultiVectorIndexSpec, PayloadValue, SparseIndexSpec,
        SparseTokenizerMode, TableId, TableKey, TableSchema, VectorIndexSpec,
    },
};
use model::{ClockCache, Error, Result};
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::sparse::coalesce_sparse_terms;
use volume::Snapshot;

const MAX_CACHED_BRANCH_DELTAS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BranchDeltaCacheKey {
    table_id: TableId,
    chain: Vec<BranchId>,
    overlay_cutoffs: Vec<Option<u64>>,
    as_of_gen: u64,
    scan_start: Vec<u8>,
}

/// Prefix byte bounds (`[start, end)`) for collecting a [`BranchDelta`].
#[derive(Clone, Copy)]
pub(crate) struct DeltaScanPrefix<'a> {
    pub(crate) start: &'a [u8],
    pub(crate) end: Option<&'a [u8]>,
}

type RowPayloadAttrs = Vec<(String, PayloadValue)>;
type CachedPayloadAttrs = Arc<Vec<RowPayloadAttrs>>;
type ExtractedSparseDoc = (u32, Vec<(u32, f32)>);

/// Bounded CLOCK cache of snapshot-validated [`BranchDelta`] structures keyed by
/// `(table_id, branch_view_identity, scan_prefix)`.
pub(crate) struct BranchDeltaCache {
    inner: RwLock<ClockCache<BranchDeltaCacheKey, Arc<BranchDelta>>>,
}

impl BranchDeltaCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(ClockCache::new(MAX_CACHED_BRANCH_DELTAS)),
        }
    }

    pub(crate) fn purge_table(&self, table_id: TableId) {
        self.inner.write().retain(|k, _| k.table_id != table_id);
    }

    pub(crate) fn get_or_collect(
        &self,
        snap: &Snapshot,
        slab: &dyn SlabPort,
        view: &View,
        table_id: TableId,
        prefix: DeltaScanPrefix<'_>,
        budget: BranchSearchBudget,
    ) -> Result<Arc<BranchDelta>> {
        let key = BranchDeltaCacheKey {
            table_id,
            chain: view.chain.clone(),
            overlay_cutoffs: view.overlay_cutoffs.clone(),
            as_of_gen: view.as_of_gen,
            scan_start: prefix.start.to_vec(),
        };
        let snap_gen = snap.generation();
        if let Some(cached) = self.inner.read().get(&key).cloned()
            && cached.snap_gen == snap_gen
        {
            if cached.exact_rows > budget.max_exact_rows {
                return Err(BranchSearchTooLarge {
                    exact_rows: cached.exact_rows,
                    max_exact_rows: budget.max_exact_rows,
                }
                .into());
            }
            return Ok(cached);
        }

        let collected = Arc::new(BranchDelta::collect(
            snap, slab, view, table_id, prefix, budget,
        )?);
        let mut cache = self.inner.write();
        if let Some(existing) = cache.get(&key).cloned()
            && existing.snap_gen == snap_gen
        {
            if existing.exact_rows > budget.max_exact_rows {
                return Err(BranchSearchTooLarge {
                    exact_rows: existing.exact_rows,
                    max_exact_rows: budget.max_exact_rows,
                }
                .into());
            }
            return Ok(existing);
        }
        cache.insert(key, Arc::clone(&collected));
        Ok(collected)
    }
}

/// Live branch row visible in Set 2 (overlay) or Set 3 (as-of-base main drift).
pub(crate) struct LiveBranchRow {
    pub(crate) key: TableKey,
    pub(crate) item: Item,
}

/// Contiguous flat `f32` matrix of valid dense vectors across [`BranchDelta::live_rows`].
pub(crate) struct DenseDeltaMatrix {
    pub(crate) dim: usize,
    pub(crate) live_indices: Vec<usize>,
    pub(crate) vectors: Vec<f32>,
}

/// Pre-computed O(changed rows) sparse corpus delta + mini inverted index over live changed rows.
pub(crate) struct SparseBranchDelta {
    pub(crate) doc_count_delta: i64,
    pub(crate) total_doc_len_delta: i64,
    pub(crate) df_deltas: HashMap<u32, i64>,
    pub(crate) live_doc_lens: Vec<u32>,
    pub(crate) postings: HashMap<u32, Vec<(u32, f32)>>,
}

/// Pre-extracted multi-vector token sets across [`BranchDelta::live_rows`].
pub(crate) struct MultiVecDeltaView {
    pub(crate) rows: Vec<(usize, Vec<Vec<f32>>)>,
}

/// Snapshot-consistent Set 2 (overlay) + Set 3 (main drift) materialized within [`BranchSearchBudget`].
pub(crate) struct BranchDelta {
    pub(crate) snap_gen: u64,
    pub(crate) exact_rows: usize,
    pub(crate) shadowed: HashSet<TableKey>,
    pub(crate) live_rows: Vec<LiveBranchRow>,
    dense_matrices: RwLock<HashMap<String, Arc<DenseDeltaMatrix>>>,
    shadowed_doc_ids: RwLock<Option<Arc<HashSet<u32>>>>,
    payload_attrs: RwLock<Option<CachedPayloadAttrs>>,
    sparse_deltas: RwLock<HashMap<String, Arc<SparseBranchDelta>>>,
    multivec_views: RwLock<HashMap<String, Arc<MultiVecDeltaView>>>,
}

impl BranchDelta {
    fn collect(
        snap: &Snapshot,
        slab: &dyn SlabPort,
        view: &View,
        table_id: TableId,
        prefix: DeltaScanPrefix<'_>,
        budget: BranchSearchBudget,
    ) -> Result<Self> {
        let range = ScanRange {
            start_inclusive: prefix.start,
            end_exclusive: prefix.end,
            after_exclusive: None,
            forward: true,
        };
        let mut shadowed: HashSet<TableKey> = HashSet::new();
        let mut live_rows: Vec<LiveBranchRow> = Vec::new();

        // Set 2: Overlay rows across the branch ancestor chain (leaf -> oldest ancestor).
        for (branch_id, cutoff) in view.chain.iter().zip(view.overlay_cutoffs.iter()) {
            let mut scanner = RangeScanner::new_at(snap, branch_id, *cutoff, range)?;
            while !scanner.is_exhausted() {
                scanner.ensure_buffered()?;
                let Some((raw_uk, val_opt)) = scanner.head_entry()? else {
                    break;
                };
                let key = keys::decode_row_key(table_id, raw_uk)?;
                if !shadowed.contains(&key) {
                    let next_exact = shadowed.len().saturating_add(1);
                    if next_exact > budget.max_exact_rows {
                        return Err(BranchSearchTooLarge {
                            exact_rows: next_exact,
                            max_exact_rows: budget.max_exact_rows,
                        }
                        .into());
                    }
                    if let Some(raw_val) = val_opt {
                        let item = view.decode_row(snap, slab, raw_val)?;
                        live_rows.push(LiveBranchRow {
                            key: key.clone(),
                            item,
                        });
                    }
                    shadowed.insert(key);
                }
                scanner.discard_head();
            }
        }

        // Set 3: Main drift since `view.as_of_gen` from `\x82branch_hist/`.
        // Keys already present in Set 2 are shadowed by the branch overlay and skipped.
        let mut hist = HistoryIter::new(snap, view.as_of_gen, range)?;
        while !hist.is_exhausted() {
            hist.ensure_buffered()?;
            let Some((raw_uk, val_opt)) = hist.head_entry() else {
                break;
            };
            let key = keys::decode_row_key(table_id, raw_uk)?;
            if !shadowed.contains(&key) {
                let next_exact = shadowed.len().saturating_add(1);
                if next_exact > budget.max_exact_rows {
                    return Err(BranchSearchTooLarge {
                        exact_rows: next_exact,
                        max_exact_rows: budget.max_exact_rows,
                    }
                    .into());
                }
                if let Some(raw_val) = val_opt {
                    let item = view.decode_row(snap, slab, raw_val)?;
                    live_rows.push(LiveBranchRow {
                        key: key.clone(),
                        item,
                    });
                }
                shadowed.insert(key);
            }
            hist.discard_head();
        }

        let exact_rows = shadowed.len();
        Ok(Self {
            snap_gen: snap.generation(),
            exact_rows,
            shadowed,
            live_rows,
            dense_matrices: RwLock::new(HashMap::new()),
            shadowed_doc_ids: RwLock::new(None),
            payload_attrs: RwLock::new(None),
            sparse_deltas: RwLock::new(HashMap::new()),
            multivec_views: RwLock::new(HashMap::new()),
        })
    }

    pub(crate) fn live_item_by_key(&self, key: &TableKey) -> Option<&Item> {
        self.live_rows
            .iter()
            .find(|r| &r.key == key)
            .map(|r| &r.item)
    }

    pub(crate) fn dense_matrix(&self, vidx: &VectorIndexSpec) -> Arc<DenseDeltaMatrix> {
        if let Some(existing) = self.dense_matrices.read().get(&vidx.name) {
            return Arc::clone(existing);
        }
        let dim = vidx.dimension as usize;
        let mut live_indices = Vec::with_capacity(self.live_rows.len());
        let mut vectors = Vec::with_capacity(self.live_rows.len().saturating_mul(dim));
        for (idx, row) in self.live_rows.iter().enumerate() {
            if let Some(AttributeValue::V(vec)) = row.item.get(&vidx.vector_attr)
                && vec.len() == dim
            {
                live_indices.push(idx);
                vectors.extend_from_slice(vec);
            }
        }
        let built = Arc::new(DenseDeltaMatrix {
            dim,
            live_indices,
            vectors,
        });
        let mut guard = self.dense_matrices.write();
        Arc::clone(guard.entry(vidx.name.clone()).or_insert(built))
    }

    pub(crate) fn shadowed_doc_ids(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        p_cache: Option<&CachedPayloadIndex>,
    ) -> Result<Arc<HashSet<u32>>> {
        if let Some(existing) = self.shadowed_doc_ids.read().as_ref() {
            return Ok(Arc::clone(existing));
        }
        let mut ids = HashSet::with_capacity(self.shadowed.len());
        if !self.shadowed.is_empty() {
            if let Some(pc) = p_cache {
                let guard = pc.state.read();
                for key in &self.shadowed {
                    let comp = key.encode_composite_key()?;
                    if let Some(&doc_id) = guard.key_to_doc.get(&comp) {
                        ids.insert(doc_id);
                    }
                }
            } else {
                let mut map_keys: Vec<Vec<u8>> = Vec::with_capacity(self.shadowed.len());
                for key in &self.shadowed {
                    let comp = key.encode_composite_key()?;
                    map_keys.push(keys::doc_map_key(table_id, &comp)?);
                }
                map_keys.sort_unstable();
                map_keys.dedup();
                for chunk in map_keys.chunks(volume::tree::MAX_INLINE_LOOKUPS) {
                    let refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
                    snap.visit_inline_sorted(&refs, |_idx, raw| {
                        if let Some(raw) = raw {
                            if raw.len() != 4 {
                                return Err(Error::corruption("invalid doc_map length"));
                            }
                            ids.insert(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]));
                        }
                        Ok(())
                    })?;
                }
            }
        }
        let built = Arc::new(ids);
        let mut guard = self.shadowed_doc_ids.write();
        Ok(Arc::clone(guard.get_or_insert(built)))
    }

    pub(crate) fn payload_attrs(&self, schema: &TableSchema) -> Result<CachedPayloadAttrs> {
        if let Some(existing) = self.payload_attrs.read().as_ref() {
            return Ok(Arc::clone(existing));
        }
        let mut out = Vec::with_capacity(self.live_rows.len());
        for row in &self.live_rows {
            out.push(extract_payload_attrs(&row.item, schema)?);
        }
        let built = Arc::new(out);
        let mut guard = self.payload_attrs.write();
        Ok(Arc::clone(guard.get_or_insert(built)))
    }

    pub(crate) fn sparse_delta(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
        shadowed_doc_ids: &HashSet<u32>,
    ) -> Result<Arc<SparseBranchDelta>> {
        if let Some(existing) = self.sparse_deltas.read().get(&spec.name) {
            return Ok(Arc::clone(existing));
        }
        let sidx_id = keys::deterministic_index_id(&spec.name);
        let mut doc_count_delta = 0i64;
        let mut total_doc_len_delta = 0i64;
        let mut df_deltas: HashMap<u32, i64> = HashMap::new();

        // Subtract main's current sparse state M(K) for every shadowed key present in main.
        if !shadowed_doc_ids.is_empty() {
            let mut sdoc_keys: Vec<Vec<u8>> = Vec::with_capacity(shadowed_doc_ids.len());
            for &doc_id in shadowed_doc_ids {
                sdoc_keys.push(keys::sparse_doc_key(table_id, sidx_id, doc_id)?);
            }
            sdoc_keys.sort_unstable();
            for chunk in sdoc_keys.chunks(volume::tree::MAX_INLINE_LOOKUPS) {
                let refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
                snap.visit_inline_sorted(&refs, |_idx, raw| {
                    if let Some(raw) = raw {
                        let rec = SparseDocRecord::decode(raw)?;
                        doc_count_delta -= 1;
                        total_doc_len_delta -= i64::from(rec.doc_len);
                        for tid in rec.term_ids {
                            *df_deltas.entry(tid).or_insert(0) -= 1;
                        }
                    }
                    Ok(())
                })?;
            }
        }

        // Add branch's effective live state V(K) across Set 2 (overlay) + Set 3 (as-of-base drift).
        let mut live_doc_lens = vec![0u32; self.live_rows.len()];
        let mut postings: HashMap<u32, Vec<(u32, f32)>> = HashMap::new();
        for (idx, row) in self.live_rows.iter().enumerate() {
            let Some((dl, terms)) = extract_item_sparse(spec, &row.item)? else {
                continue;
            };
            doc_count_delta += 1;
            total_doc_len_delta += i64::from(dl);
            live_doc_lens[idx] = dl;
            for (tid, tf) in terms {
                *df_deltas.entry(tid).or_insert(0) += 1;
                postings.entry(tid).or_default().push((idx as u32, tf));
            }
        }

        let built = Arc::new(SparseBranchDelta {
            doc_count_delta,
            total_doc_len_delta,
            df_deltas,
            live_doc_lens,
            postings,
        });
        let mut guard = self.sparse_deltas.write();
        Ok(Arc::clone(guard.entry(spec.name.clone()).or_insert(built)))
    }

    pub(crate) fn multivec_view(&self, spec: &MultiVectorIndexSpec) -> Arc<MultiVecDeltaView> {
        if let Some(existing) = self.multivec_views.read().get(&spec.name) {
            return Arc::clone(existing);
        }
        let mut rows = Vec::with_capacity(self.live_rows.len());
        for (idx, row) in self.live_rows.iter().enumerate() {
            if let Some(AttributeValue::MultiVector(doc_tokens)) = row.item.get(&spec.attribute) {
                rows.push((idx, doc_tokens.clone()));
            }
        }
        let built = Arc::new(MultiVecDeltaView { rows });
        let mut guard = self.multivec_views.write();
        Arc::clone(guard.entry(spec.name.clone()).or_insert(built))
    }
}

pub(super) fn extract_item_sparse(
    spec: &SparseIndexSpec,
    item: &Item,
) -> Result<Option<ExtractedSparseDoc>> {
    let Some(val) = item.get(&spec.attribute) else {
        return Ok(None);
    };
    match (spec.tokenizer, val) {
        (SparseTokenizerMode::UnicodeWordCjk2Gram, AttributeValue::S(text)) => {
            let (tf_pairs, total_tokens) = vector::tokenize_for_bm25(text);
            let terms = tf_pairs
                .into_iter()
                .map(|(tid, tf)| (tid, tf as f32))
                .collect();
            Ok(Some((total_tokens.max(1), terms)))
        }
        (SparseTokenizerMode::PreTokenizedSparse, AttributeValue::SparseVector(sv)) => {
            let terms = coalesce_sparse_terms(sv.iter().copied())?;
            let term_len = model::binary::checked_u32_len(terms.len(), "sparse terms")?.max(1);
            Ok(Some((term_len, terms)))
        }
        _ => Err(Error::InvalidArgument(
            "sparse attribute type does not match SparseIndexSpec tokenizer mode".into(),
        )),
    }
}
