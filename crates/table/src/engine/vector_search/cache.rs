use crate::{
    engine::{
        codec::SpfreshMapEntry,
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{ColdVectorManifest, load_cold_manifest_snap},
    },
    keys,
};
use contracts::table::TableId;
use model::Result;
use parking_lot::RwLock;
use std::{collections::HashMap, sync::Arc};
use vector::spfresh::{CentroidDirectory, PostingList, PostingListId, VectorRecordId};
use volume::{Address, Snapshot};

pub(crate) struct PkPostingIndex {
    pub(super) lists: Vec<PostingListId>,
    pub(super) vec_ids: Vec<VectorRecordId>,
    pub(super) vec_lists: Vec<PostingListId>,
}

#[derive(Clone)]
pub(super) struct CachedPostingEntry {
    pub(super) list: Arc<PostingList>,
    pub(super) raw_base_addr: Option<Address>,
    pub(super) raw_byte_len: u32,
}

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, and `pk_ord -> (lists, vec_ids)` index.
pub(crate) struct CachedSpfreshIndex {
    pub(super) global_version: u64,
    pub(crate) directory: Arc<CentroidDirectory>,
    pub(super) cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: RwLock<HashMap<PostingListId, CachedPostingEntry>>,
    pub(super) pk_index: HashMap<Vec<u8>, PkPostingIndex>,
    pub(super) record_to_doc: HashMap<VectorRecordId, u32>,
}

impl CachedSpfreshIndex {
    pub(super) fn open(snap: &Snapshot, table_id: TableId, vidx_id: u32) -> Result<Option<Self>> {
        let Some(directory) = store_io::load_centroid_directory(snap, table_id, vidx_id)? else {
            return Ok(None);
        };
        let cold_manifest = load_cold_manifest_snap(snap, table_id, vidx_id)?.map(Arc::new);
        let has_doc_map = snap.get(&keys::doc_seq_key(table_id)?)?.is_some();
        let mut grouped: HashMap<Vec<u8>, Vec<(VectorRecordId, PostingListId)>> = HashMap::new();
        let mut record_to_doc = HashMap::new();
        let map_prefix = keys::spfresh_map_prefix(table_id, vidx_id)?;
        scan_snapshot_prefix(snap, &map_prefix, None, true, |k, v| {
            let key = keys::decode_spfresh_map_key(table_id, vidx_id, k)?;
            let entry = SpfreshMapEntry::decode(v)?;
            let pk_ord = key.pk.encode_order_key()?;
            grouped
                .entry(pk_ord)
                .or_default()
                .push((entry.record_id, entry.list_id));
            if has_doc_map
                && let Some(comp_key) = k.strip_prefix(map_prefix.as_slice())
                && let Some(raw_doc) = snap.get(&keys::doc_map_key(table_id, comp_key)?)?
                && raw_doc.len() == 4
            {
                let doc_id = u32::from_be_bytes([raw_doc[0], raw_doc[1], raw_doc[2], raw_doc[3]]);
                record_to_doc.insert(entry.record_id, doc_id);
            }
            Ok(true)
        })?;

        let mut pk_index = HashMap::with_capacity(grouped.len());
        for (pk_ord, mut pairs) in grouped {
            pairs.sort_unstable_by_key(|&(id, _)| id);
            let vec_ids: Vec<VectorRecordId> = pairs.iter().map(|&(id, _)| id).collect();
            let vec_lists: Vec<PostingListId> = pairs.iter().map(|&(_, lid)| lid).collect();
            let mut lists = Vec::with_capacity(vec_lists.len());
            lists.extend_from_slice(&vec_lists);
            lists.sort_unstable();
            lists.dedup();
            pk_index.insert(
                pk_ord,
                PkPostingIndex {
                    lists,
                    vec_ids,
                    vec_lists,
                },
            );
        }

        Ok(Some(Self {
            global_version: directory.global_version,
            directory: Arc::new(directory),
            cold_manifest,
            lists: RwLock::new(HashMap::with_capacity(nlist_hint(&pk_index))),
            pk_index,
            record_to_doc,
        }))
    }

    pub(super) fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.read().get(&list_id) {
            return Ok(cached.clone());
        }
        let loaded = store_io::load_posting_list_codes_only(snap, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded.list),
            raw_base_addr: loaded.raw_base_addr,
            raw_byte_len: loaded.raw_byte_len,
        };
        let mut map = self.lists.write();
        Ok(map.entry(list_id).or_insert(entry).clone())
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.read().len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists
            .read()
            .values()
            .map(|e| e.list.raw_vecs.capacity())
            .sum()
    }
}

fn nlist_hint(pk_index: &HashMap<Vec<u8>, PkPostingIndex>) -> usize {
    pk_index
        .values()
        .map(|entry| entry.lists.len())
        .max()
        .unwrap_or(0)
}

pub(crate) struct LoadedSearchList {
    pub(crate) list: Arc<PostingList>,
    pub(crate) raw_base_addr: Option<Address>,
    pub(crate) raw_byte_len: u32,
    pub(crate) is_cold: bool,
}
