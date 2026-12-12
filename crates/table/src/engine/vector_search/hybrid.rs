use super::{
    MainDenseCandidates, SpfreshScanResult, SpfreshScanSpec,
    delta::{DeltaQuerySpec, DeltaScanOutput, cmp_table_key, scan_hot_vec_delta},
    rerank::{RerankCollectCtx, collect_hits, resolve_spfresh_key},
};
use crate::{
    engine::{
        TableEngine,
        hybrid::cache::{CachedPayloadIndex, resolve_doc_id_from_snap},
    },
    keys,
};
use contracts::table::{TableId, TableKey, VectorIndexSpec};
use model::Result;
use std::{collections::HashSet, sync::Arc};
use vector::DocBitset;
use volume::Snapshot;

/// Query specification for hybrid dense vector branch execution.
pub(crate) struct DenseHybridQuery<'a> {
    pub(crate) table_id: TableId,
    pub(crate) vidx: &'a VectorIndexSpec,
    pub(crate) query: &'a [f32],
    pub(crate) top_k: usize,
    pub(crate) nprobe: Option<usize>,
    pub(crate) oversample: usize,
    pub(crate) bitset: Option<Arc<DocBitset>>,
}

struct DenseSourceScan {
    vidx_id: u32,
    delta_shadowed: HashSet<TableKey>,
    delta_candidates: Vec<(f32, TableKey)>,
    spfresh_scan: Option<SpfreshScanResult>,
}

impl TableEngine {
    pub(crate) fn search_dense_for_hybrid_with_counts(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
    ) -> Result<MainDenseCandidates> {
        let table_id = req.table_id;
        let scan = self.scan_dense_sources(snap, req)?;
        let delta_returned = scan.delta_candidates.len();
        let mut candidates = scan.delta_candidates;
        let mut probed_lists = 0usize;
        let mut spfresh_returned = 0usize;
        if let Some(spfresh) = scan.spfresh_scan {
            probed_lists = spfresh.probed;
            spfresh_returned = spfresh.hits.len();
            collect_hits(
                RerankCollectCtx {
                    snap,
                    cached: &spfresh.cached,
                    table_id,
                    vidx_id: scan.vidx_id,
                    hits: &spfresh.hits,
                    shadowed: &scan.delta_shadowed,
                },
                &mut candidates,
            )?;
        }
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        Ok(MainDenseCandidates {
            candidates,
            probed_lists,
            delta_returned,
            spfresh_returned,
        })
    }

    pub(crate) fn search_dense_for_hybrid(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
    ) -> Result<Vec<(f32, TableKey)>> {
        let top_k = req.top_k;
        let mut res = self.search_dense_for_hybrid_with_counts(snap, req)?;
        res.candidates.truncate(top_k);
        Ok(res.candidates)
    }

    pub(crate) fn search_dense_doc_ids_for_hybrid(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
        p_cache: Option<&CachedPayloadIndex>,
    ) -> Result<Vec<(u64, f32)>> {
        let table_id = req.table_id;
        let top_k = req.top_k;
        let scan = self.scan_dense_sources(snap, req)?;

        let mut doc_hits: Vec<(u64, f32)> = Vec::with_capacity(top_k + scan.delta_candidates.len());
        for (dist, key) in scan.delta_candidates {
            if let Some(id) = resolve_doc_id(snap, table_id, &key, p_cache)? {
                doc_hits.push((u64::from(id), dist));
            }
        }

        if let Some(spfresh) = scan.spfresh_scan {
            for hit in spfresh.hits {
                if !scan.delta_shadowed.is_empty() {
                    let shadowed_match = match spfresh.cached.record_to_key.get(hit.id) {
                        Some(k) => scan.delta_shadowed.contains(k),
                        None => {
                            let key = resolve_spfresh_key(
                                snap,
                                &spfresh.cached,
                                table_id,
                                scan.vidx_id,
                                hit.id,
                            )?;
                            scan.delta_shadowed.contains(&key)
                        }
                    };
                    if shadowed_match {
                        continue;
                    }
                }
                let doc_id = match spfresh.cached.record_to_doc.get(hit.id) {
                    Some(id) => Some(id),
                    None => {
                        let key = resolve_spfresh_key(
                            snap,
                            &spfresh.cached,
                            table_id,
                            scan.vidx_id,
                            hit.id,
                        )?;
                        resolve_doc_id(snap, table_id, &key, p_cache)?
                    }
                };
                if let Some(id) = doc_id {
                    doc_hits.push((u64::from(id), hit.distance));
                }
            }
        }

        doc_hits.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        doc_hits.truncate(top_k);
        Ok(doc_hits)
    }

    fn scan_dense_sources(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
    ) -> Result<DenseSourceScan> {
        let vidx_id = keys::deterministic_index_id(&req.vidx.name);
        let metric = req.vidx.metric;
        let delta_tracker = self.vec_delta_tracker(req.table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();
        let check_visibility = self
            .get_table_schema_from_snap(snap, req.table_id)?
            .ttl
            .is_some();
        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut delta_candidates: Vec<(f32, TableKey)> = Vec::with_capacity(req.top_k);
        scan_hot_vec_delta(
            snap,
            &delta_tracker,
            observed_delta_state,
            &DeltaQuerySpec {
                table_id: req.table_id,
                vidx_id,
                dim: req.vidx.dimension as usize,
                metric,
                query: req.query,
                cap: req.top_k,
                target_pk: None,
                bitset: req.bitset.as_deref(),
                check_visibility,
            },
            DeltaScanOutput {
                shadowed: &mut delta_shadowed,
                candidates: &mut delta_candidates,
            },
        )?;
        let spfresh_scan = self.scan_spfresh_index(
            snap,
            SpfreshScanSpec {
                table_id: req.table_id,
                vidx_id,
                query: req.query,
                top_k: req.top_k,
                req_nprobe: req.nprobe,
                oversample: req.oversample.max(1),
                filter_multiplier: 1,
                target_pk: None,
                bitset: req.bitset,
                check_visibility,
            },
            &delta_shadowed,
        )?;
        Ok(DenseSourceScan {
            vidx_id,
            delta_shadowed,
            delta_candidates,
            spfresh_scan,
        })
    }
}

fn resolve_doc_id(
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Option<u32>> {
    if let Some(pc) = p_cache {
        let comp = key.encode_composite_key()?;
        Ok(pc.state.read().key_to_doc.get(&comp).copied())
    } else {
        resolve_doc_id_from_snap(snap, table_id, key)
    }
}
