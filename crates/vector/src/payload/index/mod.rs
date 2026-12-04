//! Non-PK payload inverted index supporting `Keyword`, `Numeric`, `Bool`, and `TagSet`
//! fields with sorted `u32` posting lists, range scans, boolean sets, and exact cardinality.

#![forbid(unsafe_code)]

mod mutate;
mod query;

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use model::IntHashMap;

use super::{DocBitset, PayloadFieldType, PayloadValue};
use crate::{Error, Result};

/// Finite `f64` wrapper normalizing `-0.0` to `+0.0` for deterministic `BTreeMap` ordering.
#[derive(Debug, Clone, Copy)]
pub(super) struct OrderedNumeric(pub(super) f64);

impl OrderedNumeric {
    pub(super) fn new(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "numeric payload value must be finite".into(),
            ));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Ok(Self(normalized))
    }
}

impl PartialEq for OrderedNumeric {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for OrderedNumeric {}

impl Ord for OrderedNumeric {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl PartialOrd for OrderedNumeric {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
pub(super) enum FieldIndex {
    Keyword(HashMap<String, Vec<u32>>),
    Numeric(BTreeMap<OrderedNumeric, Vec<u32>>),
    Bool([Vec<u32>; 2]),
    TagSet(HashMap<String, Vec<u32>>),
}

impl FieldIndex {
    pub(super) fn new(field_type: PayloadFieldType) -> Self {
        match field_type {
            PayloadFieldType::Keyword => Self::Keyword(HashMap::new()),
            PayloadFieldType::Numeric => Self::Numeric(BTreeMap::new()),
            PayloadFieldType::Bool => Self::Bool([Vec::new(), Vec::new()]),
            PayloadFieldType::TagSet => Self::TagSet(HashMap::new()),
        }
    }

    pub(super) fn field_type(&self) -> PayloadFieldType {
        match self {
            Self::Keyword(_) => PayloadFieldType::Keyword,
            Self::Numeric(_) => PayloadFieldType::Numeric,
            Self::Bool(_) => PayloadFieldType::Bool,
            Self::TagSet(_) => PayloadFieldType::TagSet,
        }
    }
}

/// In-memory inverted index over non-PK payload attributes for `u32` document IDs.
#[derive(Debug, Clone, Default)]
pub struct PayloadIndex {
    pub(super) fields: HashMap<Arc<str>, FieldIndex>,
    pub(super) live_docs: DocBitset,
    pub(super) doc_values: IntHashMap<u32, Vec<(Arc<str>, PayloadValue)>>,
}

impl PayloadIndex {
    /// Creates an empty [`PayloadIndex`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of live indexed documents.
    #[inline]
    pub fn total_docs(&self) -> usize {
        self.live_docs.len()
    }

    /// Returns a reference to the live-document dense bitset.
    #[inline]
    pub fn live_docs_bitset(&self) -> &DocBitset {
        &self.live_docs
    }

    #[cfg(test)]
    pub(crate) fn field_key_arc(&self, field: &str) -> Option<&Arc<str>> {
        self.fields.get_key_value(field).map(|(k, _)| k)
    }

    #[cfg(test)]
    pub(crate) fn doc_field_key_arc(&self, doc_id: u32, field: &str) -> Option<&Arc<str>> {
        self.doc_values
            .get(&doc_id)?
            .iter()
            .find(|(k, _)| k.as_ref() == field)
            .map(|(k, _)| k)
    }
}
