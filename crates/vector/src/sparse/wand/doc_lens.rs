//! Hybrid dense-slice + sparse-map document length lookup table for BM25 scoring.

#![forbid(unsafe_code)]

use std::{collections::HashMap, hash::BuildHasher};

use model::IntHashMap;

/// Default maximum `doc_id + 1` placed into the dense `Vec<u32>` fast-path (4 MiB).
pub const DEFAULT_MAX_DENSE_DOCS: usize = 1 << 20;

/// Document-length lookup table combining a zero-hash dense `Vec<u32>` fast-path
/// with an [`IntHashMap<u64, u32>`] fallback for high or sparse document IDs.
///
/// Positive document lengths within the dense range are stored directly at
/// `dense[doc_id]` (`0` indicates absence in the dense slice); any document ID
/// outside the dense range or explicitly assigned length `0` is stored in `sparse`.
#[derive(Debug, Clone)]
pub struct DocLenTable {
    dense: Vec<u32>,
    sparse: IntHashMap<u64, u32>,
    count: usize,
    max_dense_len: usize,
}

impl Default for DocLenTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for DocLenTable {
    fn eq(&self, other: &Self) -> bool {
        if self.count != other.count {
            return false;
        }
        self.iter().all(|(id, dl)| other.get(id) == Some(dl))
    }
}

impl Eq for DocLenTable {}

impl DocLenTable {
    /// Creates an empty [`DocLenTable`] with [`DEFAULT_MAX_DENSE_DOCS`].
    pub fn new() -> Self {
        Self::with_dense_limit(DEFAULT_MAX_DENSE_DOCS)
    }

    /// Creates an empty [`DocLenTable`] capping the dense slice at `max_dense_len` entries.
    pub fn with_dense_limit(max_dense_len: usize) -> Self {
        Self {
            dense: Vec::new(),
            sparse: IntHashMap::default(),
            count: 0,
            max_dense_len,
        }
    }

    /// Builds a [`DocLenTable`] from an existing `HashMap<u64, u32, S>`.
    pub fn from_map<S: BuildHasher>(map: &HashMap<u64, u32, S>) -> Self {
        Self::from_map_with_dense_limit(map, DEFAULT_MAX_DENSE_DOCS)
    }

    /// Builds a [`DocLenTable`] from `map`, capping the dense slice at `max_dense_len` entries.
    pub fn from_map_with_dense_limit<S: BuildHasher>(
        map: &HashMap<u64, u32, S>,
        max_dense_len: usize,
    ) -> Self {
        if map.is_empty() {
            return Self::with_dense_limit(max_dense_len);
        }
        let dense_cap = (map.len().saturating_mul(4)).max(1024).min(max_dense_len);

        let max_dense_idx = map
            .iter()
            .filter_map(|(&doc_id, &dl)| {
                if dl == 0 {
                    return None;
                }
                usize::try_from(doc_id).ok().filter(|&idx| idx < dense_cap)
            })
            .max();

        let mut dense = match max_dense_idx {
            Some(max_idx) => vec![0u32; max_idx + 1],
            None => Vec::new(),
        };
        let mut sparse = IntHashMap::default();

        for (&doc_id, &dl) in map {
            if dl > 0
                && let Ok(idx) = usize::try_from(doc_id)
                && idx < dense.len()
            {
                dense[idx] = dl;
            } else {
                sparse.insert(doc_id, dl);
            }
        }

        Self {
            dense,
            sparse,
            count: map.len(),
            max_dense_len,
        }
    }

    /// Number of documents stored in the table.
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table holds no documents.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Exposes the dense fast-path slice (`0` denotes an absent or sparse-fallback slot).
    #[inline]
    pub fn dense_slice(&self) -> &[u32] {
        &self.dense
    }

    /// Number of entries currently stored in the sparse `HashMap` fallback.
    #[inline]
    pub fn sparse_len(&self) -> usize {
        self.sparse.len()
    }

    /// Looks up the length of `doc_id` without hashing on the dense fast-path.
    #[inline]
    pub fn get(&self, doc_id: u64) -> Option<u32> {
        if let Ok(idx) = usize::try_from(doc_id)
            && let Some(&dl) = self.dense.get(idx)
            && dl != 0
        {
            return Some(dl);
        }
        if self.sparse.is_empty() {
            None
        } else {
            self.sparse.get(&doc_id).copied()
        }
    }

    /// Returns the length of `doc_id`, defaulting to `1` if absent.
    #[inline]
    pub fn get_or_one(&self, doc_id: u64) -> u32 {
        self.get(doc_id).unwrap_or(1)
    }

    /// Inserts or updates `doc_id` with `doc_len`, returning any previous length.
    pub fn insert(&mut self, doc_id: u64, doc_len: u32) -> Option<u32> {
        if doc_len == 0 {
            if let Ok(idx) = usize::try_from(doc_id)
                && idx < self.dense.len()
                && self.dense[idx] != 0
            {
                let old = std::mem::replace(&mut self.dense[idx], 0);
                self.sparse.insert(doc_id, 0);
                return Some(old);
            }
            let prev = self.sparse.insert(doc_id, 0);
            if prev.is_none() {
                self.count += 1;
            }
            return prev;
        }

        let adaptive_cap = self
            .dense
            .len()
            .max((self.count.saturating_add(1).saturating_mul(4)).max(1024))
            .min(self.max_dense_len);

        if let Ok(idx) = usize::try_from(doc_id)
            && idx < adaptive_cap
        {
            let prev_sparse = if self.sparse.is_empty() {
                None
            } else {
                self.sparse.remove(&doc_id)
            };
            if idx >= self.dense.len() {
                self.dense.resize(idx + 1, 0);
            }
            let prev_dense = self.dense[idx];
            self.dense[idx] = doc_len;
            if prev_dense != 0 {
                return Some(prev_dense);
            }
            if let Some(old) = prev_sparse {
                return Some(old);
            }
            self.count += 1;
            return None;
        }

        let prev = self.sparse.insert(doc_id, doc_len);
        if prev.is_none() {
            self.count += 1;
        }
        prev
    }

    /// Removes `doc_id` from the table, returning its previous length if present.
    pub fn remove(&mut self, doc_id: u64) -> Option<u32> {
        if let Ok(idx) = usize::try_from(doc_id)
            && idx < self.dense.len()
            && self.dense[idx] != 0
        {
            let prev = std::mem::replace(&mut self.dense[idx], 0);
            self.count -= 1;
            return Some(prev);
        }
        if !self.sparse.is_empty()
            && let Some(prev) = self.sparse.remove(&doc_id)
        {
            self.count -= 1;
            return Some(prev);
        }
        None
    }

    /// Iterates over all `(doc_id, doc_len)` entries across dense and sparse storage.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        let dense_iter = self
            .dense
            .iter()
            .enumerate()
            .filter_map(|(idx, &dl)| (dl != 0).then_some((idx as u64, dl)));
        let sparse_iter = self.sparse.iter().map(|(&id, &dl)| (id, dl));
        dense_iter.chain(sparse_iter)
    }
}

impl<S: BuildHasher> From<&HashMap<u64, u32, S>> for DocLenTable {
    fn from(map: &HashMap<u64, u32, S>) -> Self {
        Self::from_map(map)
    }
}

impl FromIterator<(u64, u32)> for DocLenTable {
    fn from_iter<T: IntoIterator<Item = (u64, u32)>>(iter: T) -> Self {
        let mut table = Self::new();
        for (doc_id, doc_len) in iter {
            table.insert(doc_id, doc_len);
        }
        table
    }
}
