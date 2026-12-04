use super::cache::{CachedSpfreshIndex, LoadedSearchList};
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, decode_spfresh_table_key},
        vector_tiering::decode_raw_slice_to_f32,
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{
    DocBitset, RawEncoding, SearchHit,
    spfresh::{PostingListId, VectorRecordId},
};
use volume::{Address, Snapshot};

struct HotRerankTarget {
    out_idx: usize,
    list_id: PostingListId,
    slot: usize,
    addr: Address,
}

impl TableEngine {
    pub(crate) fn load_search_list_meta(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
        loaded_meta: &mut HashMap<PostingListId, LoadedSearchList>,
    ) -> Result<Arc<vector::spfresh::PostingList>> {
        if let Some(existing) = loaded_meta.get(&list_id) {
            return Ok(Arc::clone(&existing.list));
        }
        if let Some(cold_manifest) = cached.cold_manifest.as_ref()
            && cold_manifest.lists.contains_key(&list_id)
        {
            let list = self.load_cold_posting_list(table_id, vidx_id, cold_manifest, list_id)?;
            loaded_meta.insert(
                list_id,
                LoadedSearchList {
                    list: Arc::clone(&list),
                    raw_base_addr: None,
                    raw_byte_len: 0,
                    is_cold: true,
                },
            );
            return Ok(list);
        }
        let entry = cached.get_or_load_hot_entry(snap, table_id, vidx_id, list_id)?;
        loaded_meta.insert(
            list_id,
            LoadedSearchList {
                list: Arc::clone(&entry.list),
                raw_base_addr: entry.raw_base_addr,
                raw_byte_len: entry.raw_byte_len,
                is_cold: false,
            },
        );
        Ok(entry.list)
    }

    pub(crate) fn fetch_raw_rerank_vectors(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        meta: &HashMap<PostingListId, LoadedSearchList>,
        targets: &[(PostingListId, usize, VectorRecordId)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        let dim = cached.directory.config.dim;
        let raw_encoding = cached.directory.config.raw_encoding;
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        let mut hot_targets: Vec<HotRerankTarget> = Vec::with_capacity(targets.len());
        let mut cold_targets: Vec<(usize, PostingListId, usize)> = if cached.cold_manifest.is_some()
        {
            Vec::with_capacity(targets.len())
        } else {
            Vec::new()
        };

        for (out_idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let info = meta.get(&list_id).ok_or(Error::NotFound)?;
            if info.list.record_ids.get(slot) != Some(&record_id) {
                return Err(Error::corruption("rerank slot record_id mismatch"));
            }
            if info.is_cold {
                cold_targets.push((out_idx, list_id, slot));
            } else {
                let base_addr = info.raw_base_addr.ok_or_else(|| {
                    Error::corruption("hot posting list missing companion raw extent")
                })?;
                let end_byte = (slot + 1)
                    .checked_mul(raw_stride)
                    .ok_or_else(|| Error::corruption("hot raw vector offset overflow"))?;
                if end_byte > info.raw_byte_len as usize {
                    return Err(Error::corruption("hot raw vector slot out of bounds"));
                }
                let offset = base_addr
                    .offset
                    .checked_add((slot * raw_stride) as u32)
                    .ok_or_else(|| Error::corruption("hot raw extent address overflow"))?;
                hot_targets.push(HotRerankTarget {
                    out_idx,
                    list_id,
                    slot,
                    addr: Address {
                        offset,
                        ..base_addr
                    },
                });
            }
        }

        if !hot_targets.is_empty() {
            fetch_hot_raw_vectors(
                snap,
                raw_encoding,
                dim,
                raw_stride,
                &mut hot_targets,
                out_f32,
            )?;
        }

        if !cold_targets.is_empty() {
            let cold_manifest = cached.cold_manifest.as_ref().ok_or(Error::NotFound)?;
            cold_targets.sort_unstable_by_key(|&(_, list_id, slot)| (list_id, slot));
            self.fetch_cold_raw_vectors(cold_manifest, raw_encoding, dim, &cold_targets, out_f32)?;
        }

        Ok(())
    }
}

fn fetch_hot_raw_vectors(
    snap: &Snapshot,
    raw_encoding: RawEncoding,
    dim: usize,
    raw_stride: usize,
    hot_targets: &mut [HotRerankTarget],
    out_f32: &mut [f32],
) -> Result<()> {
    hot_targets.sort_unstable_by_key(|t| (t.list_id, t.slot));
    let mut raw_buf = vec![0u8; hot_targets.len() * raw_stride];
    let mut spans: Vec<(usize, usize, Address, usize)> = Vec::with_capacity(hot_targets.len());
    let mut buf_cursor = 0usize;
    let mut i = 0usize;
    while i < hot_targets.len() {
        let start_addr = hot_targets[i].addr;
        let list_id = hot_targets[i].list_id;
        let mut end_slot = hot_targets[i].slot + 1;
        let mut j = i + 1;
        while j < hot_targets.len()
            && hot_targets[j].list_id == list_id
            && hot_targets[j].slot == end_slot
        {
            end_slot += 1;
            j += 1;
        }
        let span_bytes = (j - i) * raw_stride;
        spans.push((i, j, start_addr, buf_cursor));
        buf_cursor += span_bytes;
        i = j;
    }

    let mut batch: Vec<(Address, &mut [u8])> = Vec::with_capacity(spans.len());
    let mut rest = raw_buf.as_mut_slice();
    for &(start, end, addr, _) in &spans {
        let span_bytes = (end - start) * raw_stride;
        let (head, tail) = rest.split_at_mut(span_bytes);
        batch.push((addr, head));
        rest = tail;
    }
    snap.read_bytes_batch(&mut batch)?;

    for &(start, end, _, offset) in &spans {
        let span_bytes = (end - start) * raw_stride;
        let span_slice = &raw_buf[offset..offset + span_bytes];
        for (k, target) in hot_targets[start..end].iter().enumerate() {
            let raw_slice = &span_slice[k * raw_stride..(k + 1) * raw_stride];
            decode_raw_slice_to_f32(
                raw_encoding,
                raw_slice,
                &mut out_f32[target.out_idx * dim..(target.out_idx + 1) * dim],
            );
        }
    }
    Ok(())
}

pub(super) fn resolve_shadowed_ids(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    shadowed: &HashSet<TableKey>,
) -> Result<HashSet<VectorRecordId>> {
    let mut ids = HashSet::with_capacity(shadowed.len());
    for key in shadowed {
        let comp_key = key.encode_composite_key()?;
        let map_key = keys::spfresh_map_key(table_id, vidx_id, &comp_key)?;
        if let Some(raw) = snap.get(&map_key)? {
            let entry = SpfreshMapEntry::decode(&raw)?;
            ids.insert(entry.record_id);
        }
    }
    Ok(ids)
}

pub(super) fn resolve_spfresh_key(
    snap: &Snapshot,
    cached: &CachedSpfreshIndex,
    table_id: TableId,
    vidx_id: u32,
    record_id: VectorRecordId,
) -> Result<TableKey> {
    if let Some(key) = cached.record_to_key.get(record_id) {
        return Ok(key.clone());
    }
    let id_key = keys::spfresh_id_key(table_id, vidx_id, record_id)?;
    let raw_key = snap
        .get(&id_key)?
        .ok_or_else(|| Error::corruption("spfresh_id missing vector record"))?;
    decode_spfresh_table_key(&raw_key)
}

pub(super) struct RerankCollectCtx<'a> {
    pub(super) snap: &'a Snapshot,
    pub(super) cached: &'a CachedSpfreshIndex,
    pub(super) table_id: TableId,
    pub(super) vidx_id: u32,
    pub(super) hits: &'a [SearchHit],
    pub(super) shadowed: &'a HashSet<TableKey>,
}

pub(super) fn collect_hits(
    ctx: RerankCollectCtx<'_>,
    out: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    out.reserve(ctx.hits.len());
    for hit in ctx.hits {
        let key = resolve_spfresh_key(ctx.snap, ctx.cached, ctx.table_id, ctx.vidx_id, hit.id)?;
        if !ctx.shadowed.contains(&key) {
            out.push((hit.distance, key));
        }
    }
    Ok(())
}

pub(super) type AllowIdFn = Arc<dyn Fn(u64) -> bool + Send + Sync>;

pub(super) fn build_allow_id(
    cached: &Arc<CachedSpfreshIndex>,
    pk_ord: Option<Vec<u8>>,
    shadowed_ids: Option<HashSet<VectorRecordId>>,
    bitset: Option<Arc<DocBitset>>,
) -> Option<AllowIdFn> {
    if pk_ord.is_none() && shadowed_ids.is_none() && bitset.is_none() {
        return None;
    }
    let cached = Arc::clone(cached);
    Some(Arc::new(move |id| {
        if let Some(excluded) = shadowed_ids.as_ref()
            && excluded.contains(&id)
        {
            return false;
        }
        if let Some(pk) = pk_ord.as_ref()
            && !cached
                .pk_index
                .get(pk)
                .is_some_and(|entry| entry.vec_ids.binary_search(&id).is_ok())
        {
            return false;
        }
        if let Some(bs) = bitset.as_ref()
            && !cached
                .record_to_doc
                .get(id)
                .is_some_and(|doc_id| bs.contains(doc_id))
        {
            return false;
        }
        true
    }))
}
