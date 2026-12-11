//! O(k) generation-bounded incremental refresh for cached [`BranchDelta`] across snapshot advances.

use super::delta::{
    BranchDelta, BranchDeltaCache, BranchDeltaCacheKey, DeltaCollectReq, ExtractedSparseDoc,
    LiveBranchRow, check_budget, extract_item_sparse, read_hist_preimage,
};
use crate::{
    engine::hybrid::{cache::resolve_doc_id_from_snap, codec::SparseDocRecord},
    keys,
};
use branch::{ChangeScanStats, MAX_CHANGE_SCAN_LIMIT, changed_since_counted};
use contracts::table::{AttributeValue, Item, SparseIndexSpec, TableKey};
use model::Result;
use parking_lot::RwLock;
use std::{collections::HashSet, sync::Arc};

struct RawTouchedKey {
    key: TableKey,
    raw_key: Vec<u8>,
    first_gen: u64,
    was_shadowed: bool,
}

struct PreparedSparseUpdate {
    index_name: String,
    pre_sparse: Option<ExtractedSparseDoc>,
    cur_sparse: Option<SparseDocRecord>,
}

struct PreparedDriftUpdate {
    key: TableKey,
    was_shadowed: bool,
    preimage: Option<Item>,
    current_doc_id: Option<u32>,
    sparse_updates: Vec<PreparedSparseUpdate>,
}

struct IncrementalRefreshPlan {
    snap_gen: u64,
    incremental_safe: bool,
    stats: ChangeScanStats,
    preimage_lookups: u64,
    need_doc_ids: bool,
    prepared_sparse_names: HashSet<String>,
    updates: Vec<PreparedDriftUpdate>,
}

struct ZeroChangeAdvance {
    base_gen: u64,
    snap_gen: u64,
    overlay_gens: Vec<u64>,
    incremental_safe: bool,
    stats: ChangeScanStats,
}

pub(super) fn advance_cached(
    cache: &BranchDeltaCache,
    cache_key: &BranchDeltaCacheKey,
    existing: Arc<BranchDelta>,
    req: DeltaCollectReq<'_>,
) -> Result<Arc<BranchDelta>> {
    check_budget(existing.exact_rows, req.budget)?;
    let base_gen = existing.snap_gen;
    let snap_gen = req.snap.generation();
    let overlay_gens = existing.overlay_gens.clone();

    let (raw_touched, stats) = scan_incremental_drift(req, base_gen, &existing)?;
    let incremental_safe = cache.is_incremental_safe(snap_gen, req.current_store_gen);

    if raw_touched.is_empty() {
        drop(existing);
        return apply_zero_change_advance(
            cache,
            cache_key,
            ZeroChangeAdvance {
                base_gen,
                snap_gen,
                overlay_gens,
                incremental_safe,
                stats,
            },
            req,
        );
    }

    let plan = prepare_drift_updates(req, &existing, raw_touched, stats, incremental_safe)?;
    drop(existing);

    let mut guard = cache.inner.write();
    if let Some(current) = guard.get(cache_key).cloned()
        && current.snap_gen == snap_gen
        && current.overlay_gens == overlay_gens
    {
        check_budget(current.exact_rows, req.budget)?;
        return Ok(current);
    }

    let can_unwrap = guard.get(cache_key).is_some_and(|current| {
        current.snap_gen == base_gen && current.overlay_gens == overlay_gens
    });
    if can_unwrap && let Some(entry) = guard.remove(cache_key) {
        match Arc::try_unwrap(entry) {
            Ok(mut delta)
                if Arc::strong_count(&delta.shadowed) == 1
                    && Arc::strong_count(&delta.live_rows) == 1 =>
            {
                apply_prepared_updates(&mut delta, plan);
                let updated = Arc::new(delta);
                guard.insert(cache_key.clone(), Arc::clone(&updated));
                return Ok(updated);
            }
            Ok(delta) => {
                guard.insert(cache_key.clone(), Arc::new(delta));
            }
            Err(shared) => {
                guard.insert(cache_key.clone(), shared);
            }
        }
    }
    drop(guard);
    cache.collect_and_insert(cache_key, req, overlay_gens)
}

fn scan_incremental_drift(
    req: DeltaCollectReq<'_>,
    base_gen: u64,
    existing: &BranchDelta,
) -> Result<(Vec<RawTouchedKey>, ChangeScanStats)> {
    let mut stats = ChangeScanStats::default();
    let mut seen: HashSet<TableKey> = HashSet::new();
    let mut touched: Vec<RawTouchedKey> = Vec::new();
    let mut new_shadowed = 0usize;
    let mut cursor: Option<Vec<u8>> = None;

    loop {
        let (page, page_stats) = changed_since_counted(
            req.snap,
            Some(req.prefix.start),
            base_gen,
            cursor.as_deref(),
            MAX_CHANGE_SCAN_LIMIT,
        )?;
        stats.seeks = stats.seeks.saturating_add(page_stats.seeks);
        stats.index_keys_read = stats
            .index_keys_read
            .saturating_add(page_stats.index_keys_read);

        for entry in page.keys {
            if req
                .prefix
                .end
                .is_some_and(|end| entry.key.as_slice() >= end)
            {
                continue;
            }
            let key = keys::decode_row_key(req.table_id, &entry.key)?;
            if !seen.insert(key.clone()) {
                continue;
            }
            let was_shadowed = existing.shadowed.contains(&key);
            if !was_shadowed {
                new_shadowed = new_shadowed.saturating_add(1);
                check_budget(existing.exact_rows.saturating_add(new_shadowed), req.budget)?;
            }
            touched.push(RawTouchedKey {
                key,
                raw_key: entry.key,
                first_gen: entry.generation,
                was_shadowed,
            });
        }

        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }

    Ok((touched, stats))
}

fn prepare_drift_updates(
    req: DeltaCollectReq<'_>,
    existing: &BranchDelta,
    raw_touched: Vec<RawTouchedKey>,
    stats: ChangeScanStats,
    incremental_safe: bool,
) -> Result<IncrementalRefreshPlan> {
    let need_doc_ids = existing.shadowed_doc_ids.read().is_some();
    let sparse_specs: Vec<SparseIndexSpec> = existing
        .sparse_deltas
        .read()
        .values()
        .map(|s| s.spec.clone())
        .collect();
    let prepared_sparse_names: HashSet<String> =
        sparse_specs.iter().map(|s| s.name.clone()).collect();
    let resolve_doc = need_doc_ids || !sparse_specs.is_empty();

    let mut preimage_lookups = 0u64;
    let mut updates = Vec::with_capacity(raw_touched.len());
    for item in raw_touched {
        let preimage =
            read_hist_preimage(req.snap, req.slab, req.view, &item.raw_key, item.first_gen)?;
        preimage_lookups = preimage_lookups.saturating_add(1);

        let current_doc_id = if resolve_doc {
            resolve_doc_id_from_snap(req.snap, req.table_id, &item.key)?
        } else {
            None
        };

        let mut sparse_updates = Vec::with_capacity(sparse_specs.len());
        for spec in &sparse_specs {
            let pre_sparse = preimage
                .as_ref()
                .map(|doc| extract_item_sparse(spec, doc))
                .transpose()?
                .flatten();
            let cur_sparse = match current_doc_id {
                Some(doc_id) => {
                    let sidx_id = keys::deterministic_index_id(&spec.name);
                    let skey = keys::sparse_doc_key(req.table_id, sidx_id, doc_id)?;
                    req.snap.get_with(&skey, SparseDocRecord::decode)?
                }
                None => None,
            };
            sparse_updates.push(PreparedSparseUpdate {
                index_name: spec.name.clone(),
                pre_sparse,
                cur_sparse,
            });
        }

        updates.push(PreparedDriftUpdate {
            key: item.key,
            was_shadowed: item.was_shadowed,
            preimage,
            current_doc_id,
            sparse_updates,
        });
    }

    Ok(IncrementalRefreshPlan {
        snap_gen: req.snap.generation(),
        incremental_safe,
        stats,
        preimage_lookups,
        need_doc_ids,
        prepared_sparse_names,
        updates,
    })
}

fn apply_zero_change_advance(
    cache: &BranchDeltaCache,
    cache_key: &BranchDeltaCacheKey,
    adv: ZeroChangeAdvance,
    req: DeltaCollectReq<'_>,
) -> Result<Arc<BranchDelta>> {
    let mut guard = cache.inner.write();
    if let Some(current) = guard.get(cache_key).cloned()
        && current.snap_gen == adv.snap_gen
        && current.overlay_gens == adv.overlay_gens
    {
        check_budget(current.exact_rows, req.budget)?;
        return Ok(current);
    }

    let matches_base = guard.get(cache_key).is_some_and(|current| {
        current.snap_gen == adv.base_gen && current.overlay_gens == adv.overlay_gens
    });
    if matches_base && let Some(entry) = guard.remove(cache_key) {
        let updated = match Arc::try_unwrap(entry) {
            Ok(mut delta) => {
                delta.snap_gen = adv.snap_gen;
                delta.incremental_safe = adv.incremental_safe;
                delta.drift_scan_stats = adv.stats;
                delta.drift_preimage_lookups = 0;
                Arc::new(delta)
            }
            Err(shared) => Arc::new(shallow_advance_shell(
                &shared,
                adv.snap_gen,
                adv.incremental_safe,
                adv.stats,
            )),
        };
        guard.insert(cache_key.clone(), Arc::clone(&updated));
        return Ok(updated);
    }
    drop(guard);
    cache.collect_and_insert(cache_key, req, adv.overlay_gens)
}

fn shallow_advance_shell(
    shared: &BranchDelta,
    snap_gen: u64,
    incremental_safe: bool,
    stats: ChangeScanStats,
) -> BranchDelta {
    BranchDelta {
        snap_gen,
        overlay_gens: shared.overlay_gens.clone(),
        incremental_safe,
        exact_rows: shared.exact_rows,
        drift_scan_stats: stats,
        drift_preimage_lookups: 0,
        shadowed: Arc::clone(&shared.shadowed),
        live_rows: Arc::clone(&shared.live_rows),
        dense_matrices: RwLock::new(shared.dense_matrices.read().clone()),
        shadowed_doc_ids: RwLock::new(shared.shadowed_doc_ids.read().clone()),
        payload_attrs: RwLock::new(shared.payload_attrs.read().clone()),
        sparse_deltas: RwLock::new(shared.sparse_deltas.read().clone()),
        multivec_views: RwLock::new(shared.multivec_views.read().clone()),
    }
}

fn apply_prepared_updates(delta: &mut BranchDelta, plan: IncrementalRefreshPlan) {
    let shadowed = Arc::get_mut(&mut delta.shadowed).expect("unique shadowed Arc");
    let live_rows = Arc::get_mut(&mut delta.live_rows).expect("unique live_rows Arc");
    let dense_matrices = delta.dense_matrices.get_mut();
    let shadowed_doc_ids = delta.shadowed_doc_ids.get_mut();
    let payload_attrs = delta.payload_attrs.get_mut();
    let sparse_deltas = delta.sparse_deltas.get_mut();
    let multivec_views = delta.multivec_views.get_mut();

    if !plan.need_doc_ids
        || shadowed_doc_ids
            .as_mut()
            .is_some_and(|arc| Arc::get_mut(arc).is_none())
    {
        *shadowed_doc_ids = None;
    }
    sparse_deltas.retain(|name, arc| {
        plan.prepared_sparse_names.contains(name) && Arc::get_mut(arc).is_some()
    });
    dense_matrices.retain(|_, arc| Arc::get_mut(arc).is_some());
    multivec_views.retain(|_, arc| Arc::get_mut(arc).is_some());

    let mut added_live_row = false;
    for upd in plan.updates {
        if let Some(doc_id) = upd.current_doc_id
            && let Some(ids_arc) = shadowed_doc_ids.as_mut()
            && let Some(ids) = Arc::get_mut(ids_arc)
        {
            ids.insert(doc_id);
        }

        let new_live_idx = if !upd.was_shadowed {
            shadowed.insert(upd.key.clone());
            if let Some(item) = upd.preimage {
                let idx = live_rows.len();
                for mat_arc in dense_matrices.values_mut() {
                    if let Some(mat) = Arc::get_mut(mat_arc)
                        && let Some(AttributeValue::V(vec)) = item.get(&mat.vector_attr)
                        && vec.len() == mat.dim
                    {
                        mat.live_indices.push(idx);
                        mat.vectors.extend_from_slice(vec);
                    }
                }
                for mv_arc in multivec_views.values_mut() {
                    if let Some(mv) = Arc::get_mut(mv_arc)
                        && let Some(AttributeValue::MultiVector(toks)) = item.get(&mv.attribute)
                    {
                        mv.rows.push((idx, toks.clone()));
                    }
                }
                live_rows.push(LiveBranchRow { key: upd.key, item });
                added_live_row = true;
                Some(idx)
            } else {
                None
            }
        } else {
            None
        };

        for sp in upd.sparse_updates {
            let Some(sd_arc) = sparse_deltas.get_mut(&sp.index_name) else {
                continue;
            };
            let Some(sd) = Arc::get_mut(sd_arc) else {
                continue;
            };
            if let Some(idx) = new_live_idx {
                sd.live_doc_lens.push(0);
                if let Some((dl, terms)) = sp.pre_sparse {
                    sd.doc_count_delta += 1;
                    sd.total_doc_len_delta += i64::from(dl);
                    sd.live_doc_lens[idx] = dl;
                    for (tid, tf) in terms {
                        *sd.df_deltas.entry(tid).or_insert(0) += 1;
                        sd.postings.entry(tid).or_default().push((idx as u32, tf));
                    }
                }
            } else if upd.was_shadowed
                && let Some((dl, terms)) = sp.pre_sparse
            {
                // Undo the previous `-M_{G1}(K)` subtraction before subtracting `-M_{G2}(K)`.
                sd.doc_count_delta += 1;
                sd.total_doc_len_delta += i64::from(dl);
                for (tid, _) in terms {
                    *sd.df_deltas.entry(tid).or_insert(0) += 1;
                }
            }
            if let Some(rec) = sp.cur_sparse {
                sd.doc_count_delta -= 1;
                sd.total_doc_len_delta -= i64::from(rec.doc_len);
                for tid in rec.term_ids {
                    *sd.df_deltas.entry(tid).or_insert(0) -= 1;
                }
            }
        }
    }

    if added_live_row {
        *payload_attrs = None;
    }
    delta.snap_gen = plan.snap_gen;
    delta.incremental_safe = plan.incremental_safe;
    delta.exact_rows = shadowed.len();
    delta.drift_scan_stats = plan.stats;
    delta.drift_preimage_lookups = plan.preimage_lookups;
}
