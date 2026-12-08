//! Dense/sparse `VectorRecordId` lookup tables and sequential `doc_map` join cursor.

use crate::{engine::codec::SpfreshMapEntry, keys};
use contracts::table::{TableId, TableKey};
use model::Result;
use std::collections::HashMap;
use vector::spfresh::{PostingListId, VectorRecordId};
use volume::Snapshot;

pub(super) const DENSE_RECORD_TO_DOC_LIMIT: usize = 4 * 1024 * 1024;
const DENSE_RECORD_TO_KEY_LIMIT: usize = 262_144;

/// Dense slice-indexed `VectorRecordId -> doc_id (u32)` map with sparse overflow fallback.
pub(crate) struct RecordToDocMap {
    dense: Vec<u32>,
    overflow: HashMap<VectorRecordId, u32>,
}

impl RecordToDocMap {
    pub(super) fn from_pairs(pairs: &[(VectorRecordId, u32)]) -> Self {
        let mut max_dense: Option<usize> = None;
        for &(id, doc_id) in pairs {
            if doc_id != u32::MAX
                && let Ok(idx) = usize::try_from(id)
                && idx < DENSE_RECORD_TO_DOC_LIMIT
            {
                max_dense = Some(max_dense.map_or(idx, |m| m.max(idx)));
            }
        }
        let mut dense = match max_dense {
            Some(max_idx) => vec![u32::MAX; max_idx + 1],
            None => Vec::new(),
        };
        let mut overflow = HashMap::new();
        for &(id, doc_id) in pairs {
            if doc_id != u32::MAX
                && let Ok(idx) = usize::try_from(id)
                && idx < dense.len()
            {
                dense[idx] = doc_id;
            } else {
                overflow.insert(id, doc_id);
            }
        }
        Self { dense, overflow }
    }

    #[inline]
    pub(crate) fn get(&self, id: VectorRecordId) -> Option<u32> {
        if id < self.dense.len() as u64 {
            let doc_id = self.dense[id as usize];
            return (doc_id != u32::MAX).then_some(doc_id);
        }
        if self.overflow.is_empty() {
            return None;
        }
        self.overflow.get(&id).copied()
    }
}

/// Dense slice-indexed `VectorRecordId -> TableKey` cache with sparse overflow fallback.
pub(crate) struct RecordToKeyMap {
    dense: Vec<Option<TableKey>>,
    overflow: HashMap<VectorRecordId, TableKey>,
}

impl RecordToKeyMap {
    pub(super) fn from_pairs(pairs: Vec<(VectorRecordId, TableKey)>) -> Self {
        let mut max_dense: Option<usize> = None;
        for &(id, _) in &pairs {
            if let Ok(idx) = usize::try_from(id)
                && idx < DENSE_RECORD_TO_KEY_LIMIT
            {
                max_dense = Some(max_dense.map_or(idx, |m| m.max(idx)));
            }
        }
        let mut dense = match max_dense {
            Some(max_idx) => vec![None; max_idx + 1],
            None => Vec::new(),
        };
        let mut overflow = HashMap::new();
        for (id, key) in pairs {
            if let Ok(idx) = usize::try_from(id)
                && idx < dense.len()
            {
                dense[idx] = Some(key);
            } else {
                overflow.insert(id, key);
            }
        }
        Self { dense, overflow }
    }

    #[inline]
    pub(crate) fn get(&self, id: VectorRecordId) -> Option<&TableKey> {
        if id < self.dense.len() as u64 {
            return self.dense[id as usize].as_ref();
        }
        if self.overflow.is_empty() {
            return None;
        }
        self.overflow.get(&id)
    }
}

pub(crate) struct PkPostingIndex {
    pub(super) lists: Vec<PostingListId>,
    pub(super) vec_ids: Vec<VectorRecordId>,
    pub(super) vec_lists: Vec<PostingListId>,
}

/// Forward lockstep cursor joining `\x82tbl/<tid>/meta/doc_map/<comp_key>` sequentially
/// with `\x82tbl/<tid>/meta/spfresh_map/<vidx>/<comp_key>` without per-vector `snap.get()`.
pub(super) struct DocMapJoinCursor<'a> {
    snap: &'a Snapshot,
    prefix: Vec<u8>,
    entries: Vec<(Vec<u8>, u32)>,
    pos: usize,
    next_cursor: Option<Vec<u8>>,
    initialized: bool,
    exhausted: bool,
}

impl<'a> DocMapJoinCursor<'a> {
    pub(super) fn new(snap: &'a Snapshot, prefix: Vec<u8>) -> Self {
        Self {
            snap,
            prefix,
            entries: Vec::new(),
            pos: 0,
            next_cursor: None,
            initialized: false,
            exhausted: false,
        }
    }

    fn refill(&mut self) -> Result<bool> {
        if self.exhausted {
            return Ok(false);
        }
        loop {
            let after = if self.initialized {
                match self.next_cursor.as_deref() {
                    Some(cursor) => Some(cursor),
                    None => {
                        self.exhausted = true;
                        return Ok(false);
                    }
                }
            } else {
                self.initialized = true;
                None
            };
            let page = self
                .snap
                .scan_prefix(&self.prefix, after, volume::tree::MAX_SCAN)?;
            self.entries.clear();
            self.pos = 0;
            for (k, v) in &page.entries {
                if v.len() == 4
                    && let Some(comp_key) = k.strip_prefix(self.prefix.as_slice())
                {
                    let doc_id = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                    self.entries.push((comp_key.to_vec(), doc_id));
                }
            }
            self.next_cursor = page.next_cursor.clone();
            if !self.entries.is_empty() {
                return Ok(true);
            }
            if self.next_cursor.is_none() {
                self.exhausted = true;
                return Ok(false);
            }
        }
    }

    pub(super) fn lookup_advance(&mut self, comp_key: &[u8]) -> Result<Option<u32>> {
        loop {
            while self.pos < self.entries.len() {
                match self.entries[self.pos].0.as_slice().cmp(comp_key) {
                    std::cmp::Ordering::Less => self.pos += 1,
                    std::cmp::Ordering::Equal => {
                        let doc_id = self.entries[self.pos].1;
                        self.pos += 1;
                        return Ok(Some(doc_id));
                    }
                    std::cmp::Ordering::Greater => return Ok(None),
                }
            }
            if !self.refill()? {
                return Ok(None);
            }
        }
    }
}

pub(super) struct ScannedSpfreshMaps {
    pub(super) pk_index: HashMap<Vec<u8>, PkPostingIndex>,
    pub(super) record_to_doc: RecordToDocMap,
    pub(super) record_to_key: RecordToKeyMap,
}

/// Scans `spfresh_map` with an optional lockstep `doc_map` join and builds dense lookup maps.
pub(super) fn scan_spfresh_record_maps(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
) -> Result<ScannedSpfreshMaps> {
    let has_doc_map = snap
        .get_with(&keys::doc_seq_key(table_id)?, |_| Ok(()))?
        .is_some();
    let mut doc_cursor = if has_doc_map {
        Some(DocMapJoinCursor::new(snap, keys::doc_map_prefix(table_id)?))
    } else {
        None
    };
    let mut grouped: HashMap<Vec<u8>, Vec<(VectorRecordId, PostingListId)>> = HashMap::new();
    let mut doc_pairs: Vec<(VectorRecordId, u32)> = Vec::new();
    let mut key_pairs: Vec<(VectorRecordId, TableKey)> = Vec::new();
    let map_prefix = keys::spfresh_map_prefix(table_id, vidx_id)?;
    crate::engine::store_io::scan_snapshot_prefix(snap, &map_prefix, None, true, |k, v| {
        let key = keys::decode_spfresh_map_key(table_id, vidx_id, k)?;
        let entry = SpfreshMapEntry::decode(v)?;
        let pk_ord = key.pk.encode_order_key()?;
        grouped
            .entry(pk_ord)
            .or_default()
            .push((entry.record_id, entry.list_id));
        if let Some(cursor) = doc_cursor.as_mut()
            && let Some(comp_key) = k.strip_prefix(map_prefix.as_slice())
            && let Some(doc_id) = cursor.lookup_advance(comp_key)?
        {
            doc_pairs.push((entry.record_id, doc_id));
        }
        key_pairs.push((entry.record_id, key));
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

    Ok(ScannedSpfreshMaps {
        pk_index,
        record_to_doc: RecordToDocMap::from_pairs(&doc_pairs),
        record_to_key: RecordToKeyMap::from_pairs(key_pairs),
    })
}
