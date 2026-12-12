//! Bounded three-set branch delta collector (`overlay ∪ main drift`) and snapshot-keyed cache.

use super::{BranchSearchBudget, BranchSearchTooLarge, delta_refresh};
use crate::{
    engine::{
        branch_view::TableBranchViewExt,
        codec::row_is_expired,
        hybrid::{
            cache::resolve_doc_id_from_snap,
            codec::{SparseDocRecord, extract_payload_attrs},
        },
    },
    keys,
};
use branch::{
    ChangeScanStats, MAX_CHANGE_SCAN_LIMIT, RangeScanner, ScanRange, View, changed_since_counted,
    codec::State,
    keys::{OverlayEntry, branch_hist_key, branch_state_key, decode_overlay_value},
};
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
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use vector::sparse::coalesce_sparse_terms;
use volume::{Snapshot, Store};

const MAX_CACHED_BRANCH_DELTAS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct BranchDeltaCacheKey {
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

/// Parameters for snapshot-consistent [`BranchDeltaCache::get_or_collect`].
#[derive(Clone, Copy)]
pub(crate) struct DeltaCollectReq<'a> {
    pub(crate) snap: &'a Snapshot,
    pub(crate) slab: &'a dyn SlabPort,
    pub(crate) view: &'a View,
    pub(crate) table_id: TableId,
    pub(crate) prefix: DeltaScanPrefix<'a>,
    pub(crate) budget: BranchSearchBudget,
    pub(crate) store: &'a Store,
}

type RowPayloadAttrs = Vec<(String, PayloadValue)>;
type CachedPayloadAttrs = Arc<Vec<RowPayloadAttrs>>;
pub(super) type ExtractedSparseDoc = (u32, Vec<(u32, f32)>);

/// RAII guard marking an in-flight main-trunk COW pre-image commit so incremental drift refresh
/// never advances its safe watermark past a concurrently staging write.
pub(crate) struct BranchPreimageCommitGuard<'a> {
    cache: &'a BranchDeltaCache,
}

impl Drop for BranchPreimageCommitGuard<'_> {
    fn drop(&mut self) {
        self.cache
            .inflight_preimage_commits
            .fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bounded CLOCK cache of snapshot-validated [`BranchDelta`] structures keyed by
/// `(table_id, branch_view_identity, scan_prefix)`.
pub(crate) struct BranchDeltaCache {
    pub(super) inner: RwLock<ClockCache<BranchDeltaCacheKey, Arc<BranchDelta>>>,
    inflight_preimage_commits: AtomicUsize,
    #[cfg(test)]
    pub(super) after_generation_read: parking_lot::Mutex<Option<Box<GenerationReadHook>>>,
}

#[cfg(test)]
type GenerationReadHook = dyn FnOnce(u64) + Send;

impl BranchDeltaCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(ClockCache::new(MAX_CACHED_BRANCH_DELTAS)),
            inflight_preimage_commits: AtomicUsize::new(0),
            #[cfg(test)]
            after_generation_read: parking_lot::Mutex::new(None),
        }
    }

    pub(crate) fn purge_table(&self, table_id: TableId) {
        self.inner.write().retain(|k, _| k.table_id != table_id);
    }

    pub(crate) fn begin_preimage_commit(&self) -> BranchPreimageCommitGuard<'_> {
        self.inflight_preimage_commits
            .fetch_add(1, Ordering::SeqCst);
        BranchPreimageCommitGuard { cache: self }
    }

    pub(super) fn is_incremental_safe(&self, req: DeltaCollectReq<'_>) -> Result<bool> {
        // Read the live generation after checking the guard. A writer could have committed
        // a change tagged at or below the snapshot generation just before dropping its guard.
        Ok(self.inflight_preimage_commits.load(Ordering::SeqCst) == 0
            && self.live_generation(req.store)? == req.snap.generation())
    }

    fn live_generation(&self, store: &Store) -> Result<u64> {
        let generation = store.generation()?;
        #[cfg(test)]
        if let Some(hook) = self.after_generation_read.lock().take() {
            hook(generation);
        }
        Ok(generation)
    }

    pub(crate) fn get_or_collect(&self, req: DeltaCollectReq<'_>) -> Result<Arc<BranchDelta>> {
        let key = BranchDeltaCacheKey {
            table_id: req.table_id,
            chain: req.view.chain.clone(),
            overlay_cutoffs: req.view.overlay_cutoffs.clone(),
            as_of_gen: req.view.as_of_gen,
            scan_start: req.prefix.start.to_vec(),
        };
        let overlay_gens = read_chain_overlay_gens(req.snap, req.view)?;
        let snap_gen = req.snap.generation();
        let cached = self.inner.read().get(&key).cloned();
        if let Some(cached) = cached {
            if cached.snap_gen == snap_gen && cached.overlay_gens == overlay_gens {
                check_budget(cached.exact_rows, req.budget)?;
                return Ok(cached);
            }
            if cached.incremental_safe
                && snap_gen > cached.snap_gen
                && cached.overlay_gens == overlay_gens
            {
                return delta_refresh::advance_cached(self, &key, cached, req);
            }
        }
        self.collect_and_insert(&key, req, overlay_gens)
    }

    pub(super) fn collect_and_insert(
        &self,
        key: &BranchDeltaCacheKey,
        req: DeltaCollectReq<'_>,
        overlay_gens: Vec<u64>,
    ) -> Result<Arc<BranchDelta>> {
        let snap_gen = req.snap.generation();
        let incremental_safe = self.is_incremental_safe(req)?;
        let collected = Arc::new(BranchDelta::collect(req, overlay_gens, incremental_safe)?);
        let mut cache = self.inner.write();
        if let Some(existing) = cache.get(key).cloned()
            && existing.snap_gen == snap_gen
            && existing.overlay_gens == collected.overlay_gens
        {
            check_budget(existing.exact_rows, req.budget)?;
            return Ok(existing);
        }
        let should_insert = cache.get(key).is_none_or(|existing| {
            existing.snap_gen < snap_gen || existing.overlay_gens != collected.overlay_gens
        });
        if should_insert {
            cache.insert(key.clone(), Arc::clone(&collected));
        }
        Ok(collected)
    }
}

/// Live branch row visible in Set 2 (overlay) or Set 3 (as-of-base main drift).
#[derive(Clone)]
pub(crate) struct LiveBranchRow {
    pub(crate) key: TableKey,
    pub(crate) item: Item,
}

/// Contiguous flat `f32` matrix of valid dense vectors across [`BranchDelta::live_rows`].
pub(crate) struct DenseDeltaMatrix {
    pub(super) vector_attr: String,
    pub(crate) dim: usize,
    pub(crate) live_indices: Vec<usize>,
    pub(crate) vectors: Vec<f32>,
}

/// Pre-computed O(changed rows) sparse corpus delta + mini inverted index over live changed rows.
pub(crate) struct SparseBranchDelta {
    pub(super) spec: SparseIndexSpec,
    pub(crate) doc_count_delta: i64,
    pub(crate) total_doc_len_delta: i64,
    pub(crate) df_deltas: HashMap<u32, i64>,
    pub(crate) live_doc_lens: Vec<u32>,
    pub(crate) postings: HashMap<u32, Vec<(u32, f32)>>,
}

/// Indices of rows with token matrices owned by [`BranchDelta::live_rows`].
pub(crate) struct MultiVecDeltaView {
    attribute: String,
    pub(super) live_indices: Vec<usize>,
}

impl MultiVecDeltaView {
    pub(super) fn tokens<'a>(&self, item: &'a Item) -> Option<&'a [Vec<f32>]> {
        match item.get(&self.attribute) {
            Some(AttributeValue::MultiVector(tokens)) => Some(tokens),
            _ => None,
        }
    }

    pub(super) fn index_row(&mut self, idx: usize, item: &Item) {
        if self.tokens(item).is_some() {
            self.live_indices.push(idx);
        }
    }
}

/// Snapshot-consistent Set 2 (overlay) + Set 3 (main drift) materialized within [`BranchSearchBudget`].
pub(crate) struct BranchDelta {
    pub(crate) snap_gen: u64,
    pub(super) overlay_gens: Vec<u64>,
    pub(super) incremental_safe: bool,
    pub(crate) exact_rows: usize,
    pub(crate) drift_scan_stats: ChangeScanStats,
    pub(crate) drift_preimage_lookups: u64,
    pub(crate) shadowed: Arc<HashSet<TableKey>>,
    pub(crate) live_rows: Arc<Vec<LiveBranchRow>>,
    pub(super) dense_matrices: RwLock<HashMap<String, Arc<DenseDeltaMatrix>>>,
    pub(super) shadowed_doc_ids: RwLock<Option<Arc<HashSet<u32>>>>,
    pub(super) payload_attrs: RwLock<Option<CachedPayloadAttrs>>,
    pub(super) sparse_deltas: RwLock<HashMap<String, Arc<SparseBranchDelta>>>,
    pub(super) multivec_views: RwLock<HashMap<String, Arc<MultiVecDeltaView>>>,
}

impl BranchDelta {
    pub(super) fn collect(
        req: DeltaCollectReq<'_>,
        overlay_gens: Vec<u64>,
        incremental_safe: bool,
    ) -> Result<Self> {
        let range = ScanRange {
            start_inclusive: req.prefix.start,
            end_exclusive: req.prefix.end,
            after_exclusive: None,
            forward: true,
        };
        let mut shadowed: HashSet<TableKey> = HashSet::new();
        let mut live_rows: Vec<LiveBranchRow> = Vec::new();

        // Set 2: Overlay rows across the branch ancestor chain (leaf -> oldest ancestor).
        for (branch_id, cutoff) in req.view.chain.iter().zip(req.view.overlay_cutoffs.iter()) {
            let mut scanner = RangeScanner::new_at(req.snap, branch_id, *cutoff, range)?;
            while !scanner.is_exhausted() {
                scanner.ensure_buffered()?;
                let Some((raw_uk, val_opt)) = scanner.head_entry()? else {
                    break;
                };
                let key = keys::decode_row_key(req.table_id, raw_uk)?;
                if !shadowed.contains(&key) {
                    check_budget(shadowed.len().saturating_add(1), req.budget)?;
                    if let Some(raw_val) = val_opt
                        && !row_is_expired(raw_val)
                    {
                        let item = req.view.decode_row(req.snap, req.slab, raw_val)?;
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

        // Set 3: Main drift since `view.as_of_gen` via generation-ordered `\x82branch_hgen/`.
        // Keys already in Set 2 (or already resolved at an earlier write_gen > as_of_gen) are skipped.
        let mut drift_scan_stats = ChangeScanStats::default();
        let mut drift_preimage_lookups = 0u64;
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let (page, stats) = changed_since_counted(
                req.snap,
                Some(req.prefix.start),
                req.view.as_of_gen,
                cursor.as_deref(),
                MAX_CHANGE_SCAN_LIMIT,
            )?;
            drift_scan_stats.seeks = drift_scan_stats.seeks.saturating_add(stats.seeks);
            drift_scan_stats.index_keys_read = drift_scan_stats
                .index_keys_read
                .saturating_add(stats.index_keys_read);

            for entry in page.keys {
                if req
                    .prefix
                    .end
                    .is_some_and(|end| entry.key.as_slice() >= end)
                {
                    continue;
                }
                let key = keys::decode_row_key(req.table_id, &entry.key)?;
                if shadowed.contains(&key) {
                    continue;
                }
                check_budget(shadowed.len().saturating_add(1), req.budget)?;
                let preimage =
                    read_hist_preimage(req.snap, req.slab, req.view, &entry.key, entry.generation)?;
                drift_preimage_lookups = drift_preimage_lookups.saturating_add(1);
                if let Some(item) = preimage {
                    live_rows.push(LiveBranchRow {
                        key: key.clone(),
                        item,
                    });
                }
                shadowed.insert(key);
            }

            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = Some(next);
        }

        let exact_rows = shadowed.len();
        Ok(Self {
            snap_gen: req.snap.generation(),
            overlay_gens,
            incremental_safe,
            exact_rows,
            drift_scan_stats,
            drift_preimage_lookups,
            shadowed: Arc::new(shadowed),
            live_rows: Arc::new(live_rows),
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
            vector_attr: vidx.vector_attr.clone(),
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
    ) -> Result<Arc<HashSet<u32>>> {
        if let Some(existing) = self.shadowed_doc_ids.read().as_ref() {
            return Ok(Arc::clone(existing));
        }
        let mut ids = HashSet::with_capacity(self.shadowed.len());
        for key in self.shadowed.iter() {
            if let Some(doc_id) = resolve_doc_id_from_snap(snap, table_id, key)? {
                ids.insert(doc_id);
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
        for row in self.live_rows.iter() {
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
        for &doc_id in shadowed_doc_ids {
            let key = keys::sparse_doc_key(table_id, sidx_id, doc_id)?;
            if let Some(rec) = snap.get_with(&key, SparseDocRecord::decode)? {
                doc_count_delta -= 1;
                total_doc_len_delta -= i64::from(rec.doc_len);
                for tid in rec.term_ids {
                    *df_deltas.entry(tid).or_insert(0) -= 1;
                }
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
            spec: spec.clone(),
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
        let mut view = MultiVecDeltaView {
            attribute: spec.attribute.clone(),
            live_indices: Vec::with_capacity(self.live_rows.len()),
        };
        for (idx, row) in self.live_rows.iter().enumerate() {
            view.index_row(idx, &row.item);
        }
        let built = Arc::new(view);
        let mut guard = self.multivec_views.write();
        Arc::clone(guard.entry(spec.name.clone()).or_insert(built))
    }
}

pub(super) fn check_budget(exact_rows: usize, budget: BranchSearchBudget) -> Result<()> {
    if exact_rows > budget.max_exact_rows {
        return Err(BranchSearchTooLarge {
            exact_rows,
            max_exact_rows: budget.max_exact_rows,
        }
        .into());
    }
    Ok(())
}

pub(super) fn read_hist_preimage(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    view: &View,
    raw_user_key: &[u8],
    write_gen: u64,
) -> Result<Option<Item>> {
    let hist_key = branch_hist_key(raw_user_key, write_gen)?;
    snap.get_with(&hist_key, |raw| match decode_overlay_value(raw)? {
        OverlayEntry::Live(raw_val) if !row_is_expired(raw_val) => {
            Ok(Some(view.decode_row(snap, slab, raw_val)?))
        }
        _ => Ok(None),
    })?
    .ok_or_else(|| {
        Error::Corruption("missing branch history pre-image for change-index entry".into())
    })
}

fn read_chain_overlay_gens(snap: &Snapshot, view: &View) -> Result<Vec<u64>> {
    let mut gens = Vec::with_capacity(view.chain.len());
    for (branch_id, cutoff) in view.chain.iter().zip(view.overlay_cutoffs.iter()) {
        if cutoff.is_some() {
            gens.push(0);
        } else {
            let state_key = branch_state_key(branch_id);
            let last = snap
                .get_with(&state_key, State::decode)?
                .map_or(0, |s| s.last_overlay_gen);
            gens.push(last);
        }
    }
    Ok(gens)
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
