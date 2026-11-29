//! Non-PK payload inverted index types, compact `u32` doc-id sets, dense bitsets,
//! and cost-based query plan optimizer.

#![forbid(unsafe_code)]

pub mod index;
pub mod optimizer;

pub use index::PayloadIndex;
pub use optimizer::{FilterExecutionPlan, OptimizerConfig, PlannedFilter, plan_filter};

/// Indexed payload field type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadFieldType {
    Keyword,
    Numeric,
    Bool,
    TagSet,
}

/// Typed payload value stored for a document field.
#[derive(Debug, Clone, PartialEq)]
pub enum PayloadValue {
    Keyword(String),
    Numeric(f64),
    Bool(bool),
    TagSet(Vec<String>),
}

impl PayloadValue {
    /// Returns the corresponding [`PayloadFieldType`].
    pub const fn field_type(&self) -> PayloadFieldType {
        match self {
            Self::Keyword(_) => PayloadFieldType::Keyword,
            Self::Numeric(_) => PayloadFieldType::Numeric,
            Self::Bool(_) => PayloadFieldType::Bool,
            Self::TagSet(_) => PayloadFieldType::TagSet,
        }
    }
}

/// Scalar value used in equality and `In` predicates.
#[derive(Debug, Clone, PartialEq)]
pub enum PayloadQueryValue {
    Keyword(String),
    Numeric(f64),
    Bool(bool),
}

/// Composable boolean and range payload filter predicate.
#[derive(Debug, Clone, PartialEq)]
pub enum PayloadPredicate {
    Eq {
        field: String,
        value: PayloadQueryValue,
    },
    In {
        field: String,
        values: Vec<PayloadQueryValue>,
    },
    Range {
        field: String,
        min: Option<f64>,
        min_inclusive: bool,
        max: Option<f64>,
        max_inclusive: bool,
    },
    BoolEq {
        field: String,
        value: bool,
    },
    TagContainsAny {
        field: String,
        tags: Vec<String>,
    },
    TagContainsAll {
        field: String,
        tags: Vec<String>,
    },
    And(Vec<PayloadPredicate>),
    Or(Vec<PayloadPredicate>),
}

/// Compact dense bitset over `u32` document IDs backed by `u64` words.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocBitset {
    words: Vec<u64>,
    count: usize,
}

impl DocBitset {
    /// Creates an empty [`DocBitset`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DocBitset`] pre-sized for `num_bits` documents.
    pub fn with_capacity_bits(num_bits: usize) -> Self {
        let words = num_bits.div_ceil(64);
        Self {
            words: Vec::with_capacity(words),
            count: 0,
        }
    }

    /// Builds a [`DocBitset`] from a slice of `u32` document IDs.
    pub fn from_sorted_ids(ids: &[u32]) -> Self {
        let Some(&max_id) = ids.iter().max() else {
            return Self::new();
        };
        let mut bs = Self {
            words: vec![0u64; (max_id as usize) / 64 + 1],
            count: 0,
        };
        for &id in ids {
            bs.insert(id);
        }
        bs
    }

    /// Number of set document IDs.
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no document IDs are set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Sets bit `doc_id`, returning `true` if it was newly inserted.
    #[inline]
    pub fn insert(&mut self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let bit = 1u64 << ((doc_id as usize) % 64);
        if word_idx >= self.words.len() {
            self.words.resize(word_idx + 1, 0);
        }
        let w = &mut self.words[word_idx];
        let existed = (*w & bit) != 0;
        if !existed {
            *w |= bit;
            self.count += 1;
        }
        !existed
    }

    /// Clears bit `doc_id`, returning `true` if it was previously set.
    #[inline]
    pub fn remove(&mut self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let Some(w) = self.words.get_mut(word_idx) else {
            return false;
        };
        let bit = 1u64 << ((doc_id as usize) % 64);
        let existed = (*w & bit) != 0;
        if existed {
            *w &= !bit;
            self.count -= 1;
        }
        existed
    }

    /// Returns `true` if `doc_id` is set in O(1).
    #[inline]
    pub fn contains(&self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let Some(&w) = self.words.get(word_idx) else {
            return false;
        };
        let bit = 1u64 << ((doc_id as usize) % 64);
        (w & bit) != 0
    }

    /// Computes word-wise intersection `self & other`.
    pub fn intersect(&self, other: &Self) -> Self {
        let min_words = self.words.len().min(other.words.len());
        let mut words = Vec::with_capacity(min_words);
        let mut count = 0usize;
        for (&a, &b) in self.words[..min_words]
            .iter()
            .zip(&other.words[..min_words])
        {
            let w = a & b;
            count += w.count_ones() as usize;
            words.push(w);
        }
        Self { words, count }
    }

    /// Computes word-wise union `self | other`.
    pub fn union(&self, other: &Self) -> Self {
        let max_words = self.words.len().max(other.words.len());
        let mut words = Vec::with_capacity(max_words);
        let mut count = 0usize;
        for idx in 0..max_words {
            let a = self.words.get(idx).copied().unwrap_or(0);
            let b = other.words.get(idx).copied().unwrap_or(0);
            let w = a | b;
            count += w.count_ones() as usize;
            words.push(w);
        }
        Self { words, count }
    }

    /// Collects all set document IDs in ascending order.
    pub fn to_sorted_vec(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.count);
        for (word_idx, &word_val) in self.words.iter().enumerate() {
            let mut w = word_val;
            let base = (word_idx as u32) * 64;
            while w != 0 {
                let tz = w.trailing_zeros();
                out.push(base + tz);
                w &= w - 1;
            }
        }
        out
    }
}

/// Hybrid representation of matching `u32` document IDs as either a sorted slice or dense bitset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocIdSet {
    Sorted(Vec<u32>),
    Bitset(DocBitset),
}

impl Default for DocIdSet {
    fn default() -> Self {
        Self::empty()
    }
}

impl DocIdSet {
    /// Creates an empty [`DocIdSet`].
    pub const fn empty() -> Self {
        Self::Sorted(Vec::new())
    }

    /// Wraps already-sorted unique `u32` doc IDs.
    pub fn from_sorted(ids: Vec<u32>) -> Self {
        Self::Sorted(ids)
    }

    /// Wraps a [`DocBitset`].
    pub fn from_bitset(bs: DocBitset) -> Self {
        Self::Bitset(bs)
    }

    /// Number of matching document IDs.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Sorted(v) => v.len(),
            Self::Bitset(b) => b.len(),
        }
    }

    /// Returns `true` if the set is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if `doc_id` is present in the set.
    #[inline]
    pub fn contains(&self, doc_id: u32) -> bool {
        match self {
            Self::Sorted(v) => v.binary_search(&doc_id).is_ok(),
            Self::Bitset(b) => b.contains(doc_id),
        }
    }

    /// Computes the set intersection `self ∩ other`.
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Sorted(a), _) => other.intersect_sorted_slice(a),
            (_, Self::Sorted(b)) => self.intersect_sorted_slice(b),
            (Self::Bitset(a), Self::Bitset(b)) => Self::Bitset(a.intersect(b)),
        }
    }

    /// Computes the set intersection `self ∩ sorted` directly against a sorted `u32` slice
    /// without cloning `sorted` into an intermediate `Vec<u32>`.
    pub fn intersect_sorted_slice(&self, sorted: &[u32]) -> Self {
        if sorted.is_empty() || self.is_empty() {
            return Self::empty();
        }
        match self {
            Self::Sorted(a) => Self::Sorted(intersect_sorted(a, sorted)),
            Self::Bitset(b) => {
                let ids: Vec<u32> = sorted
                    .iter()
                    .copied()
                    .filter(|&id| b.contains(id))
                    .collect();
                Self::Sorted(ids)
            }
        }
    }

    /// Computes the set union `self ∪ other`.
    pub fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Sorted(a), Self::Sorted(b)) => Self::Sorted(union_sorted(a, b)),
            (Self::Bitset(a), Self::Bitset(b)) => Self::Bitset(a.union(b)),
            (Self::Sorted(s), Self::Bitset(b)) | (Self::Bitset(b), Self::Sorted(s)) => {
                let mut out = b.clone();
                for &id in s {
                    out.insert(id);
                }
                Self::Bitset(out)
            }
        }
    }

    /// Materializes all document IDs as a sorted `Vec<u32>`.
    pub fn to_sorted_vec(&self) -> Vec<u32> {
        match self {
            Self::Sorted(v) => v.clone(),
            Self::Bitset(b) => b.to_sorted_vec(),
        }
    }

    /// Materializes all document IDs as a dense [`DocBitset`].
    pub fn to_bitset(&self) -> DocBitset {
        match self {
            Self::Sorted(v) => DocBitset::from_sorted_ids(v),
            Self::Bitset(b) => b.clone(),
        }
    }

    /// Consumes `self` into a dense [`DocBitset`].
    pub fn into_bitset(self) -> DocBitset {
        match self {
            Self::Sorted(v) => DocBitset::from_sorted_ids(&v),
            Self::Bitset(b) => b,
        }
    }
}

pub(crate) fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(small.len());
    if small.len().saturating_mul(16) < large.len() {
        let mut lo = 0usize;
        for &x in small {
            let rel = large[lo..].partition_point(|&y| y < x);
            lo += rel;
            if large.get(lo) == Some(&x) {
                out.push(x);
                lo += 1;
            }
        }
    } else {
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    out.push(a[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
    }
    out
}

pub(crate) fn union_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}
