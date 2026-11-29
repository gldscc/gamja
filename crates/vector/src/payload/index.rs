//! Non-PK payload inverted index supporting `Keyword`, `Numeric`, `Bool`, and `TagSet`
//! fields with sorted `u32` posting lists, range scans, boolean sets, and exact cardinality.

#![forbid(unsafe_code)]

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Bound,
    sync::Arc,
};

use super::{
    DocBitset, DocIdSet, PayloadFieldType, PayloadPredicate, PayloadQueryValue, PayloadValue,
};
use crate::{Error, Result};

/// Finite `f64` wrapper normalizing `-0.0` to `+0.0` for deterministic `BTreeMap` ordering.
#[derive(Debug, Clone, Copy)]
struct OrderedNumeric(f64);

impl OrderedNumeric {
    fn new(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "numeric payload value must be finite",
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
enum FieldIndex {
    Keyword(HashMap<String, Vec<u32>>),
    Numeric(BTreeMap<OrderedNumeric, Vec<u32>>),
    Bool([Vec<u32>; 2]),
    TagSet(HashMap<String, Vec<u32>>),
}

impl FieldIndex {
    fn new(field_type: PayloadFieldType) -> Self {
        match field_type {
            PayloadFieldType::Keyword => Self::Keyword(HashMap::new()),
            PayloadFieldType::Numeric => Self::Numeric(BTreeMap::new()),
            PayloadFieldType::Bool => Self::Bool([Vec::new(), Vec::new()]),
            PayloadFieldType::TagSet => Self::TagSet(HashMap::new()),
        }
    }

    fn field_type(&self) -> PayloadFieldType {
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
    fields: HashMap<Arc<str>, FieldIndex>,
    live_docs: DocBitset,
    doc_values: HashMap<u32, Vec<(Arc<str>, PayloadValue)>>,
}

impl PayloadIndex {
    /// Creates an empty [`PayloadIndex`].
    pub fn new() -> Self {
        Self::default()
    }

    fn intern_field(&mut self, name: &str, field_type: PayloadFieldType) -> Arc<str> {
        if let Some((canonical, _)) = self.fields.get_key_value(name) {
            return Arc::clone(canonical);
        }
        let canonical: Arc<str> = Arc::from(name);
        self.fields
            .insert(Arc::clone(&canonical), FieldIndex::new(field_type));
        canonical
    }

    /// Registers an indexed payload field of `field_type`.
    pub fn define_field(
        &mut self,
        name: impl Into<String>,
        field_type: PayloadFieldType,
    ) -> Result<()> {
        let name = name.into();
        if name.is_empty() {
            return Err(Error::InvalidArgument("payload field name cannot be empty"));
        }
        if let Some(existing) = self.fields.get(name.as_str()) {
            if existing.field_type() != field_type {
                return Err(Error::InvalidArgument(
                    "payload field already defined with different type",
                ));
            }
            return Ok(());
        }
        self.fields
            .insert(Arc::<str>::from(name), FieldIndex::new(field_type));
        Ok(())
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

    /// Inserts or replaces all indexed payload attributes for `doc_id`.
    pub fn upsert_doc(&mut self, doc_id: u32, attrs: &[(&str, PayloadValue)]) -> Result<()> {
        let mut validated: Vec<(&str, PayloadValue)> = Vec::with_capacity(attrs.len());
        let mut seen_fields: HashMap<&str, PayloadFieldType> = HashMap::with_capacity(attrs.len());

        for (field_name, value) in attrs {
            if field_name.is_empty() {
                return Err(Error::InvalidArgument("payload field name cannot be empty"));
            }
            let ftype = value.field_type();
            if seen_fields.insert(field_name, ftype).is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate payload field in upsert_doc",
                ));
            }
            if let Some(existing) = self.fields.get(*field_name)
                && existing.field_type() != ftype
            {
                return Err(Error::InvalidArgument(
                    "payload value type mismatch against field schema",
                ));
            }
            let clean_val = match value {
                PayloadValue::Keyword(s) => PayloadValue::Keyword(s.clone()),
                PayloadValue::Numeric(n) => {
                    let ord = OrderedNumeric::new(*n)?;
                    PayloadValue::Numeric(ord.0)
                }
                PayloadValue::Bool(b) => PayloadValue::Bool(*b),
                PayloadValue::TagSet(tags) => {
                    let unique: BTreeSet<String> = tags.iter().cloned().collect();
                    PayloadValue::TagSet(unique.into_iter().collect())
                }
            };
            validated.push((*field_name, clean_val));
        }

        self.remove_doc(doc_id);
        self.live_docs.insert(doc_id);

        let mut stored_attrs = Vec::with_capacity(validated.len());
        for (field_name, val) in validated {
            let canonical = self.intern_field(field_name, val.field_type());
            if let Some(fidx) = self.fields.get_mut(canonical.as_ref()) {
                insert_field_posting(fidx, doc_id, &val)?;
            }
            stored_attrs.push((canonical, val));
        }
        self.doc_values.insert(doc_id, stored_attrs);
        Ok(())
    }

    /// Removes `doc_id` from all payload inverted lists and live-document tracking.
    pub fn remove_doc(&mut self, doc_id: u32) -> bool {
        if !self.live_docs.remove(doc_id) {
            return false;
        }
        if let Some(old_attrs) = self.doc_values.remove(&doc_id) {
            for (field_name, val) in old_attrs {
                if let Some(fidx) = self.fields.get_mut(field_name.as_ref()) {
                    remove_field_posting(fidx, doc_id, &val);
                }
            }
        }
        true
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

    /// Evaluates `predicate` and returns the matching [`DocIdSet`].
    pub fn evaluate(&self, predicate: &PayloadPredicate) -> Result<DocIdSet> {
        match predicate {
            PayloadPredicate::Eq { field, value } => self.eval_eq(field, value),
            PayloadPredicate::In { field, values } => self.eval_in(field, values),
            PayloadPredicate::Range {
                field,
                min,
                min_inclusive,
                max,
                max_inclusive,
            } => self.eval_range(field, *min, *min_inclusive, *max, *max_inclusive),
            PayloadPredicate::BoolEq { field, value } => {
                self.eval_eq(field, &PayloadQueryValue::Bool(*value))
            }
            PayloadPredicate::TagContainsAny { field, tags } => self.eval_tags_any(field, tags),
            PayloadPredicate::TagContainsAll { field, tags } => self.eval_tags_all(field, tags),
            PayloadPredicate::And(children) => self.eval_and(children),
            PayloadPredicate::Or(children) => self.eval_or(children),
        }
    }

    /// Returns the exact cardinality (number of matching documents) for `predicate`.
    pub fn estimate_cardinality(&self, predicate: &PayloadPredicate) -> Result<usize> {
        match predicate {
            PayloadPredicate::Eq { field, value } => self.count_eq(field, value),
            PayloadPredicate::BoolEq { field, value } => {
                self.count_eq(field, &PayloadQueryValue::Bool(*value))
            }
            PayloadPredicate::Range {
                field,
                min,
                min_inclusive,
                max,
                max_inclusive,
            } => self.count_range(field, *min, *min_inclusive, *max, *max_inclusive),
            _ => Ok(self.evaluate(predicate)?.len()),
        }
    }

    fn eval_eq(&self, field: &str, value: &PayloadQueryValue) -> Result<DocIdSet> {
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let slice = lookup_eq_slice(fidx, value)?;
        Ok(DocIdSet::from_sorted(slice.to_vec()))
    }

    fn count_eq(&self, field: &str, value: &PayloadQueryValue) -> Result<usize> {
        let Some(fidx) = self.fields.get(field) else {
            return Ok(0);
        };
        Ok(lookup_eq_slice(fidx, value)?.len())
    }

    fn eval_in(&self, field: &str, values: &[PayloadQueryValue]) -> Result<DocIdSet> {
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        if values.is_empty() {
            return Ok(DocIdSet::empty());
        }
        let mut acc = DocIdSet::empty();
        for val in values {
            let slice = lookup_eq_slice(fidx, val)?;
            if !slice.is_empty() {
                acc = acc.union(&DocIdSet::from_sorted(slice.to_vec()));
            }
        }
        Ok(acc)
    }

    fn eval_range(
        &self,
        field: &str,
        min: Option<f64>,
        min_inclusive: bool,
        max: Option<f64>,
        max_inclusive: bool,
    ) -> Result<DocIdSet> {
        let (lo, hi) = build_numeric_bounds(min, min_inclusive, max, max_inclusive)?;
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let FieldIndex::Numeric(map) = fidx else {
            return Err(Error::InvalidArgument(
                "Range predicate requires Numeric payload field",
            ));
        };
        if empty_bounds(&lo, &hi) {
            return Ok(DocIdSet::empty());
        }
        let mut ids = Vec::new();
        for (_, list) in map.range((lo, hi)) {
            ids.extend_from_slice(list);
        }
        ids.sort_unstable();
        Ok(DocIdSet::from_sorted(ids))
    }

    fn count_range(
        &self,
        field: &str,
        min: Option<f64>,
        min_inclusive: bool,
        max: Option<f64>,
        max_inclusive: bool,
    ) -> Result<usize> {
        let (lo, hi) = build_numeric_bounds(min, min_inclusive, max, max_inclusive)?;
        let Some(fidx) = self.fields.get(field) else {
            return Ok(0);
        };
        let FieldIndex::Numeric(map) = fidx else {
            return Err(Error::InvalidArgument(
                "Range predicate requires Numeric payload field",
            ));
        };
        if empty_bounds(&lo, &hi) {
            return Ok(0);
        }
        Ok(map.range((lo, hi)).map(|(_, list)| list.len()).sum())
    }

    fn eval_tags_any(&self, field: &str, tags: &[String]) -> Result<DocIdSet> {
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let FieldIndex::TagSet(map) = fidx else {
            return Err(Error::InvalidArgument(
                "TagContainsAny predicate requires TagSet payload field",
            ));
        };
        let mut acc = DocIdSet::empty();
        for tag in tags {
            if let Some(list) = map.get(tag) {
                acc = acc.union(&DocIdSet::from_sorted(list.clone()));
            }
        }
        Ok(acc)
    }

    fn eval_tags_all(&self, field: &str, tags: &[String]) -> Result<DocIdSet> {
        if tags.is_empty() {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        }
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let FieldIndex::TagSet(map) = fidx else {
            return Err(Error::InvalidArgument(
                "TagContainsAll predicate requires TagSet payload field",
            ));
        };
        let mut lists: Vec<&[u32]> = Vec::with_capacity(tags.len());
        for tag in tags {
            let Some(list) = map.get(tag) else {
                return Ok(DocIdSet::empty());
            };
            lists.push(list.as_slice());
        }
        lists.sort_by_key(|l| l.len());
        if lists[0].is_empty() {
            return Ok(DocIdSet::empty());
        }
        let mut acc = if lists.len() == 1 {
            DocIdSet::from_sorted(lists[0].to_vec())
        } else {
            DocIdSet::from_sorted(super::intersect_sorted(lists[0], lists[1]))
        };
        for list in lists.iter().skip(2) {
            if acc.is_empty() {
                break;
            }
            acc = acc.intersect_sorted_slice(list);
        }
        Ok(acc)
    }

    fn eval_and(&self, children: &[PayloadPredicate]) -> Result<DocIdSet> {
        if children.is_empty() {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        }
        if children.len() == 1 {
            return self.evaluate(&children[0]);
        }
        let mut ordered: Vec<(u8, usize, usize)> = children
            .iter()
            .enumerate()
            .map(|(idx, child)| {
                let (tier, est) = self.and_child_priority(child);
                (tier, est, idx)
            })
            .collect();
        ordered.sort_unstable();

        let mut iter = ordered.into_iter().map(|(_, _, idx)| &children[idx]);
        let Some(first) = iter.next() else {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        };
        let mut acc = self.evaluate(first)?;
        for child in iter {
            if acc.is_empty() {
                return Ok(DocIdSet::empty());
            }
            acc = self.intersect_with_predicate(acc, child)?;
        }
        Ok(acc)
    }

    fn and_child_priority(&self, pred: &PayloadPredicate) -> (u8, usize) {
        match pred {
            PayloadPredicate::Eq { field, value } => (0, self.count_eq(field, value).unwrap_or(0)),
            PayloadPredicate::BoolEq { field, value } => (
                0,
                self.count_eq(field, &PayloadQueryValue::Bool(*value))
                    .unwrap_or(0),
            ),
            PayloadPredicate::TagContainsAll { field, tags } => {
                let est = if tags.is_empty() {
                    self.live_docs.len()
                } else if let Some(FieldIndex::TagSet(map)) = self.fields.get(field.as_str()) {
                    tags.iter()
                        .map(|t| map.get(t).map_or(0, Vec::len))
                        .min()
                        .unwrap_or(0)
                } else {
                    0
                };
                (0, est)
            }
            PayloadPredicate::In { field, values } => {
                let est = if let Some(fidx) = self.fields.get(field.as_str()) {
                    values
                        .iter()
                        .map(|v| lookup_eq_slice(fidx, v).map_or(0, |s| s.len()))
                        .sum()
                } else {
                    0
                };
                (1, est)
            }
            PayloadPredicate::TagContainsAny { field, tags } => {
                let est = if let Some(FieldIndex::TagSet(map)) = self.fields.get(field.as_str()) {
                    tags.iter().map(|t| map.get(t).map_or(0, Vec::len)).sum()
                } else {
                    0
                };
                (1, est)
            }
            PayloadPredicate::Range { .. } | PayloadPredicate::And(_) => (2, usize::MAX),
            PayloadPredicate::Or(_) => (3, usize::MAX),
        }
    }

    fn intersect_with_predicate(
        &self,
        acc: DocIdSet,
        child: &PayloadPredicate,
    ) -> Result<DocIdSet> {
        match child {
            PayloadPredicate::Eq { field, value } => {
                let Some(fidx) = self.fields.get(field.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let slice = lookup_eq_slice(fidx, value)?;
                Ok(acc.intersect_sorted_slice(slice))
            }
            PayloadPredicate::BoolEq { field, value } => {
                let Some(fidx) = self.fields.get(field.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let slice = lookup_eq_slice(fidx, &PayloadQueryValue::Bool(*value))?;
                Ok(acc.intersect_sorted_slice(slice))
            }
            PayloadPredicate::TagContainsAll { field, tags } if !tags.is_empty() => {
                let Some(fidx) = self.fields.get(field.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let FieldIndex::TagSet(map) = fidx else {
                    return Err(Error::InvalidArgument(
                        "TagContainsAll predicate requires TagSet payload field",
                    ));
                };
                let mut lists: Vec<&[u32]> = Vec::with_capacity(tags.len());
                for tag in tags {
                    let Some(list) = map.get(tag) else {
                        return Ok(DocIdSet::empty());
                    };
                    lists.push(list.as_slice());
                }
                lists.sort_by_key(|l| l.len());
                let mut cur = acc;
                for list in lists {
                    if cur.is_empty() {
                        return Ok(DocIdSet::empty());
                    }
                    cur = cur.intersect_sorted_slice(list);
                }
                Ok(cur)
            }
            _ => {
                let rhs = self.evaluate(child)?;
                Ok(acc.intersect(&rhs))
            }
        }
    }

    fn eval_or(&self, children: &[PayloadPredicate]) -> Result<DocIdSet> {
        let mut acc = DocIdSet::empty();
        for child in children {
            let rhs = self.evaluate(child)?;
            if !rhs.is_empty() {
                acc = if acc.is_empty() { rhs } else { acc.union(&rhs) };
            }
        }
        Ok(acc)
    }
}

fn build_numeric_bounds(
    min: Option<f64>,
    min_inclusive: bool,
    max: Option<f64>,
    max_inclusive: bool,
) -> Result<(Bound<OrderedNumeric>, Bound<OrderedNumeric>)> {
    let lo = match min {
        Some(v) => {
            let ord = OrderedNumeric::new(v)?;
            if min_inclusive {
                Bound::Included(ord)
            } else {
                Bound::Excluded(ord)
            }
        }
        None => Bound::Unbounded,
    };
    let hi = match max {
        Some(v) => {
            let ord = OrderedNumeric::new(v)?;
            if max_inclusive {
                Bound::Included(ord)
            } else {
                Bound::Excluded(ord)
            }
        }
        None => Bound::Unbounded,
    };
    Ok((lo, hi))
}

fn empty_bounds(lo: &Bound<OrderedNumeric>, hi: &Bound<OrderedNumeric>) -> bool {
    match (lo, hi) {
        (Bound::Included(a), Bound::Included(b)) => a > b,
        (Bound::Included(a), Bound::Excluded(b))
        | (Bound::Excluded(a), Bound::Included(b))
        | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
        _ => false,
    }
}

fn lookup_eq_slice<'a>(fidx: &'a FieldIndex, value: &PayloadQueryValue) -> Result<&'a [u32]> {
    match (fidx, value) {
        (FieldIndex::Keyword(map), PayloadQueryValue::Keyword(k)) => {
            Ok(map.get(k).map_or(&[], Vec::as_slice))
        }
        (FieldIndex::Numeric(map), PayloadQueryValue::Numeric(n)) => {
            let ord = OrderedNumeric::new(*n)?;
            Ok(map.get(&ord).map_or(&[], Vec::as_slice))
        }
        (FieldIndex::Bool(buckets), PayloadQueryValue::Bool(b)) => Ok(&buckets[usize::from(*b)]),
        (FieldIndex::TagSet(map), PayloadQueryValue::Keyword(tag)) => {
            Ok(map.get(tag).map_or(&[], Vec::as_slice))
        }
        _ => Err(Error::InvalidArgument(
            "payload predicate value type does not match field type",
        )),
    }
}

fn insert_sorted_unique(vec: &mut Vec<u32>, doc_id: u32) {
    if let Err(pos) = vec.binary_search(&doc_id) {
        vec.insert(pos, doc_id);
    }
}

fn remove_sorted(vec: &mut Vec<u32>, doc_id: u32) {
    if let Ok(pos) = vec.binary_search(&doc_id) {
        vec.remove(pos);
    }
}

fn insert_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) -> Result<()> {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            insert_sorted_unique(map.entry(s.clone()).or_default(), doc_id);
            Ok(())
        }
        (FieldIndex::Numeric(map), PayloadValue::Numeric(n)) => {
            let ord = OrderedNumeric::new(*n)?;
            insert_sorted_unique(map.entry(ord).or_default(), doc_id);
            Ok(())
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => {
            insert_sorted_unique(&mut buckets[usize::from(*b)], doc_id);
            Ok(())
        }
        (FieldIndex::TagSet(map), PayloadValue::TagSet(tags)) => {
            for tag in tags {
                insert_sorted_unique(map.entry(tag.clone()).or_default(), doc_id);
            }
            Ok(())
        }
        _ => Err(Error::InvalidArgument("payload field type mismatch")),
    }
}

fn remove_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            if let Some(list) = map.get_mut(s) {
                remove_sorted(list, doc_id);
                if list.is_empty() {
                    map.remove(s);
                }
            }
        }
        (FieldIndex::Numeric(map), PayloadValue::Numeric(n)) => {
            if let Ok(ord) = OrderedNumeric::new(*n)
                && let Some(list) = map.get_mut(&ord)
            {
                remove_sorted(list, doc_id);
                if list.is_empty() {
                    map.remove(&ord);
                }
            }
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => {
            remove_sorted(&mut buckets[usize::from(*b)], doc_id);
        }
        (FieldIndex::TagSet(map), PayloadValue::TagSet(tags)) => {
            for tag in tags {
                if let Some(list) = map.get_mut(tag) {
                    remove_sorted(list, doc_id);
                    if list.is_empty() {
                        map.remove(tag);
                    }
                }
            }
        }
        _ => {}
    }
}
