//! Schema definition, incremental bounded document upsert/removal, `doc_id` reuse/compaction,
//! and posting maintenance for [`PayloadIndex`].

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};

#[cfg(test)]
use model::IntHashMap;

#[cfg(test)]
use super::super::DocBitset;
use super::super::{PayloadFieldType, PayloadValue};
use super::{FieldIndex, OrderedNumeric, PayloadIndex};
use crate::{Error, Result};

struct PreflightDelta {
    removed_postings: usize,
    added_postings: usize,
}

impl PayloadIndex {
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
        if name.is_empty() || name.len() > self.limits.max_value_bytes {
            return Err(Error::InvalidArgument(
                "payload field name must be non-empty and within byte bounds".into(),
            ));
        }
        if let Some(existing) = self.fields.get(name.as_str()) {
            if existing.field_type() != field_type {
                return Err(Error::InvalidArgument(
                    "payload field already defined with different type".into(),
                ));
            }
            return Ok(());
        }
        if self.fields.len() >= self.limits.max_fields {
            return Err(Error::ResourceExhausted(
                "payload field limit reached".into(),
            ));
        }
        self.fields
            .insert(Arc::<str>::from(name), FieldIndex::new(field_type));
        Ok(())
    }

    /// Inserts or incrementally updates all indexed payload attributes for `doc_id`.
    pub fn upsert_doc(&mut self, doc_id: u32, attrs: &[(&str, PayloadValue)]) -> Result<()> {
        let validated = self.validate_attrs(attrs)?;
        let delta = self.preflight_bounds(doc_id, &validated)?;

        let old_attrs = self.doc_values.remove(&doc_id);
        let stored_attrs = self.apply_incremental_diff(doc_id, old_attrs.as_deref(), validated)?;

        self.live_docs.insert(doc_id);
        self.doc_id_allocator.mark_used(doc_id);
        self.doc_values.insert(doc_id, stored_attrs);
        self.total_postings = self
            .total_postings
            .saturating_sub(delta.removed_postings)
            .saturating_add(delta.added_postings);
        Ok(())
    }

    /// Upserts a document identified by `u64` external ID, allocating or reusing a compact
    /// `u32` internal `doc_id` cleanly without `u32` wraparound under churn.
    #[cfg(test)]
    pub(crate) fn upsert_doc_u64(
        &mut self,
        external_id: u64,
        attrs: &[(&str, PayloadValue)],
    ) -> Result<u32> {
        if let Some(&internal_id) = self.ext_to_internal.get(&external_id) {
            self.upsert_doc(internal_id, attrs)?;
            return Ok(internal_id);
        }
        let internal_id = self.doc_id_allocator.alloc()?;
        if let Err(err) = self.upsert_doc(internal_id, attrs) {
            let _ = self.doc_id_allocator.free(internal_id);
            return Err(err);
        }
        self.ext_to_internal.insert(external_id, internal_id);
        self.internal_to_ext.insert(internal_id, external_id);
        Ok(internal_id)
    }

    /// Removes `doc_id` from all payload inverted lists and live-document tracking.
    pub fn remove_doc(&mut self, doc_id: u32) -> bool {
        if !self.live_docs.remove(doc_id) {
            return false;
        }
        if let Some(old_attrs) = self.doc_values.remove(&doc_id) {
            let mut removed = 0usize;
            for (field_name, val) in old_attrs {
                if let Some(fidx) = self.fields.get_mut(field_name.as_ref()) {
                    removed += remove_field_posting(fidx, doc_id, &val);
                }
            }
            self.total_postings = self.total_postings.saturating_sub(removed);
        }
        true
    }

    /// Removes a document by its `u64` external ID and frees its `u32` internal slot for reuse.
    #[cfg(test)]
    pub(crate) fn remove_doc_u64(&mut self, external_id: u64) -> bool {
        let Some(internal_id) = self.ext_to_internal.remove(&external_id) else {
            return false;
        };
        self.internal_to_ext.remove(&internal_id);
        let removed = self.remove_doc(internal_id);
        let _ = self.doc_id_allocator.free(internal_id);
        removed
    }

    /// Compacts sparse live internal `u32` document IDs into dense `0..total_docs()` slots,
    /// returning `(external_id, new_internal_id)` mappings for `u64`-tracked documents.
    #[cfg(test)]
    pub(crate) fn compact_doc_ids(&mut self) -> Result<Vec<(u64, u32)>> {
        let old_ids = self.live_docs.to_sorted_vec();
        let new_count = u32::try_from(old_ids.len())
            .map_err(|_| Error::ResourceExhausted("compacted doc_id exceeds u32".into()))?;
        let mut remap: IntHashMap<u32, u32> = IntHashMap::default();
        remap.reserve(old_ids.len());
        for (new_idx, &old_id) in old_ids.iter().enumerate() {
            remap.insert(old_id, new_idx as u32);
        }

        let mut new_live = DocBitset::with_capacity_bits(old_ids.len());
        for new_id in 0..new_count {
            new_live.insert(new_id);
        }
        self.live_docs = new_live;

        for fidx in self.fields.values_mut() {
            remap_field_postings(fidx, &remap);
        }

        let old_values = std::mem::take(&mut self.doc_values);
        for (old_id, attrs) in old_values {
            if let Some(&new_id) = remap.get(&old_id) {
                self.doc_values.insert(new_id, attrs);
            }
        }

        let mut mapped_out = Vec::with_capacity(self.ext_to_internal.len());
        let old_ext = std::mem::take(&mut self.ext_to_internal);
        self.internal_to_ext.clear();
        for (ext_id, old_id) in old_ext {
            if let Some(&new_id) = remap.get(&old_id) {
                self.ext_to_internal.insert(ext_id, new_id);
                self.internal_to_ext.insert(new_id, ext_id);
                mapped_out.push((ext_id, new_id));
            }
        }
        mapped_out.sort_unstable_by_key(|&(ext_id, _)| ext_id);
        self.doc_id_allocator.reset_dense(new_count);
        Ok(mapped_out)
    }

    fn validate_attrs<'a>(
        &self,
        attrs: &[(&'a str, PayloadValue)],
    ) -> Result<Vec<(&'a str, PayloadValue)>> {
        let mut validated = Vec::with_capacity(attrs.len());
        let mut seen_fields: HashMap<&str, PayloadFieldType> = HashMap::with_capacity(attrs.len());

        for (field_name, value) in attrs {
            if field_name.is_empty() || field_name.len() > self.limits.max_value_bytes {
                return Err(Error::InvalidArgument(
                    "payload field name must be non-empty and within byte bounds".into(),
                ));
            }
            let ftype = value.field_type();
            if seen_fields.insert(field_name, ftype).is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate payload field in upsert_doc".into(),
                ));
            }
            if let Some(existing) = self.fields.get(*field_name)
                && existing.field_type() != ftype
            {
                return Err(Error::InvalidArgument(
                    "payload value type mismatch against field schema".into(),
                ));
            }
            let clean_val = match value {
                PayloadValue::Keyword(s) => {
                    if s.len() > self.limits.max_value_bytes {
                        return Err(Error::InvalidArgument(
                            "keyword payload value exceeds byte bound".into(),
                        ));
                    }
                    PayloadValue::Keyword(s.clone())
                }
                PayloadValue::Int(i) => PayloadValue::Float(OrderedNumeric::new(*i as f64)?.0),
                PayloadValue::Float(n) => PayloadValue::Float(OrderedNumeric::new(*n)?.0),
                PayloadValue::Bool(b) => PayloadValue::Bool(*b),
                PayloadValue::TagSet(tags) => {
                    if tags.len() > self.limits.max_tags_per_doc {
                        return Err(Error::InvalidArgument(
                            "tag set exceeds max_tags_per_doc bound".into(),
                        ));
                    }
                    let mut unique = BTreeSet::new();
                    for tag in tags {
                        if tag.len() > self.limits.max_value_bytes {
                            return Err(Error::InvalidArgument(
                                "payload tag exceeds byte bound".into(),
                            ));
                        }
                        unique.insert(tag.clone());
                    }
                    PayloadValue::TagSet(unique.into_iter().collect())
                }
            };
            validated.push((*field_name, clean_val));
        }
        Ok(validated)
    }

    fn preflight_bounds(
        &self,
        doc_id: u32,
        validated: &[(&str, PayloadValue)],
    ) -> Result<PreflightDelta> {
        if !self.live_docs.contains(doc_id) && self.live_docs.len() >= self.limits.max_docs {
            return Err(Error::ResourceExhausted(
                "payload index max_docs limit reached".into(),
            ));
        }
        let new_fields = validated
            .iter()
            .filter(|(name, _)| !self.fields.contains_key(*name))
            .count();
        if self.fields.len().saturating_add(new_fields) > self.limits.max_fields {
            return Err(Error::ResourceExhausted(
                "payload field limit reached".into(),
            ));
        }

        let old_attrs = self
            .doc_values
            .get(&doc_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut removed_postings = 0usize;
        let mut added_postings = 0usize;

        for (old_field, old_val) in old_attrs {
            if !validated.iter().any(|(f, _)| *f == old_field.as_ref()) {
                removed_postings += posting_len(old_val);
            }
        }
        for (field_name, new_val) in validated {
            let old_val = old_attrs
                .iter()
                .find(|(f, _)| f.as_ref() == *field_name)
                .map(|(_, v)| v);
            let fidx = self.fields.get(*field_name);
            let (rem, add, retired_terms, new_terms) = diff_field_counts(fidx, old_val, new_val);
            removed_postings += rem;
            added_postings += add;
            let current_terms = fidx.map_or(0, FieldIndex::term_count);
            let projected_terms = current_terms
                .saturating_sub(retired_terms)
                .saturating_add(new_terms);
            if projected_terms > self.limits.max_terms_per_field {
                return Err(Error::ResourceExhausted(
                    "payload max_terms_per_field limit reached".into(),
                ));
            }
        }

        let projected = self
            .total_postings
            .saturating_sub(removed_postings)
            .checked_add(added_postings)
            .ok_or_else(|| Error::ResourceExhausted("payload total_postings overflow".into()))?;
        if projected > self.limits.max_total_postings {
            return Err(Error::ResourceExhausted(
                "payload max_total_postings limit reached".into(),
            ));
        }
        Ok(PreflightDelta {
            removed_postings,
            added_postings,
        })
    }

    fn apply_incremental_diff(
        &mut self,
        doc_id: u32,
        old_attrs: Option<&[(Arc<str>, PayloadValue)]>,
        validated: Vec<(&str, PayloadValue)>,
    ) -> Result<Vec<(Arc<str>, PayloadValue)>> {
        let old_map: HashMap<&str, &PayloadValue> = old_attrs
            .unwrap_or(&[])
            .iter()
            .map(|(k, v)| (k.as_ref(), v))
            .collect();
        let new_names: HashSet<&str> = validated.iter().map(|(f, _)| *f).collect();

        if let Some(old) = old_attrs {
            for (old_field, old_val) in old {
                if !new_names.contains(old_field.as_ref())
                    && let Some(fidx) = self.fields.get_mut(old_field.as_ref())
                {
                    remove_field_posting(fidx, doc_id, old_val);
                }
            }
        }

        let mut stored_attrs = Vec::with_capacity(validated.len());
        for (field_name, new_val) in validated {
            let canonical = self.intern_field(field_name, new_val.field_type());
            if let Some(fidx) = self.fields.get_mut(canonical.as_ref()) {
                match old_map.get(field_name).copied() {
                    Some(old_val) if values_equal(old_val, &new_val) => {}
                    Some(PayloadValue::TagSet(old_tags)) => {
                        if let PayloadValue::TagSet(new_tags) = &new_val {
                            apply_tagset_diff(fidx, doc_id, old_tags, new_tags)?;
                        }
                    }
                    Some(old_val) => {
                        remove_field_posting(fidx, doc_id, old_val);
                        insert_field_posting(fidx, doc_id, &new_val)?;
                    }
                    None => {
                        insert_field_posting(fidx, doc_id, &new_val)?;
                    }
                }
            }
            stored_attrs.push((canonical, new_val));
        }
        Ok(stored_attrs)
    }
}

fn posting_len(val: &PayloadValue) -> usize {
    match val {
        PayloadValue::TagSet(tags) => tags.len(),
        _ => 1,
    }
}

fn values_equal(a: &PayloadValue, b: &PayloadValue) -> bool {
    match (a, b) {
        (PayloadValue::Keyword(x), PayloadValue::Keyword(y)) => x == y,
        (
            a @ (PayloadValue::Int(_) | PayloadValue::Float(_)),
            b @ (PayloadValue::Int(_) | PayloadValue::Float(_)),
        ) => a.as_f64().map(f64::to_bits) == b.as_f64().map(f64::to_bits),
        (PayloadValue::Bool(x), PayloadValue::Bool(y)) => x == y,
        (PayloadValue::TagSet(x), PayloadValue::TagSet(y)) => x == y,
        _ => false,
    }
}

fn diff_field_counts(
    fidx: Option<&FieldIndex>,
    old_val: Option<&PayloadValue>,
    new_val: &PayloadValue,
) -> (usize, usize, usize, usize) {
    if let Some(old) = old_val
        && values_equal(old, new_val)
    {
        return (0, 0, 0, 0);
    }
    if let (Some(PayloadValue::TagSet(old_tags)), PayloadValue::TagSet(new_tags)) =
        (old_val, new_val)
    {
        let old_set: HashSet<&str> = old_tags.iter().map(String::as_str).collect();
        let new_set: HashSet<&str> = new_tags.iter().map(String::as_str).collect();
        let mut removed = 0usize;
        let mut retired_terms = 0usize;
        for tag in old_tags {
            if !new_set.contains(tag.as_str()) {
                removed += 1;
                if term_posting_len(fidx, &PayloadValue::Keyword(tag.clone())) == 1 {
                    retired_terms += 1;
                }
            }
        }
        let mut added = 0usize;
        let mut new_terms = 0usize;
        for tag in new_tags {
            if !old_set.contains(tag.as_str()) {
                added += 1;
                if term_posting_len(fidx, &PayloadValue::Keyword(tag.clone())) == 0 {
                    new_terms += 1;
                }
            }
        }
        return (removed, added, retired_terms, new_terms);
    }
    let removed = old_val.map_or(0, posting_len);
    let retired_terms = match old_val {
        Some(PayloadValue::TagSet(tags)) => tags
            .iter()
            .filter(|tag| term_posting_len(fidx, &PayloadValue::Keyword((*tag).clone())) == 1)
            .count(),
        Some(v) => usize::from(term_posting_len(fidx, v) == 1),
        None => 0,
    };
    let added = posting_len(new_val);
    let new_terms = match new_val {
        PayloadValue::TagSet(tags) => tags
            .iter()
            .filter(|tag| term_posting_len(fidx, &PayloadValue::Keyword((*tag).clone())) == 0)
            .count(),
        _ => usize::from(term_posting_len(fidx, new_val) == 0),
    };
    (removed, added, retired_terms, new_terms)
}

fn term_posting_len(fidx: Option<&FieldIndex>, val: &PayloadValue) -> usize {
    let Some(fidx) = fidx else {
        return 0;
    };
    match (fidx, val) {
        (FieldIndex::Keyword(m), PayloadValue::Keyword(s))
        | (FieldIndex::TagSet(m), PayloadValue::Keyword(s)) => m.get(s).map_or(0, Vec::len),
        (FieldIndex::Numeric(m), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => v
            .as_f64()
            .and_then(|n| OrderedNumeric::new(n).ok())
            .and_then(|ord| m.get(&ord))
            .map_or(0, Vec::len),
        (FieldIndex::Bool(_), PayloadValue::Bool(_)) => 2,
        _ => 0,
    }
}

fn apply_tagset_diff(
    fidx: &mut FieldIndex,
    doc_id: u32,
    old_tags: &[String],
    new_tags: &[String],
) -> Result<()> {
    let FieldIndex::TagSet(map) = fidx else {
        return Err(Error::InvalidArgument("payload field type mismatch".into()));
    };
    let old_set: HashSet<&str> = old_tags.iter().map(String::as_str).collect();
    let new_set: HashSet<&str> = new_tags.iter().map(String::as_str).collect();
    for tag in old_tags {
        if !new_set.contains(tag.as_str())
            && let Some(list) = map.get_mut(tag)
        {
            remove_sorted(list, doc_id);
            if list.is_empty() {
                map.remove(tag);
            }
        }
    }
    for tag in new_tags {
        if !old_set.contains(tag.as_str()) {
            insert_sorted_unique(map.entry(tag.clone()).or_default(), doc_id);
        }
    }
    Ok(())
}

#[cfg(test)]
fn remap_field_postings(fidx: &mut FieldIndex, remap: &IntHashMap<u32, u32>) {
    let remap_vec = |vec: &mut Vec<u32>| {
        for id in vec.iter_mut() {
            if let Some(&new_id) = remap.get(id) {
                *id = new_id;
            }
        }
    };
    match fidx {
        FieldIndex::Keyword(map) | FieldIndex::TagSet(map) => {
            for list in map.values_mut() {
                remap_vec(list);
            }
        }
        FieldIndex::Numeric(map) => {
            for list in map.values_mut() {
                remap_vec(list);
            }
        }
        FieldIndex::Bool([f, t]) => {
            remap_vec(f);
            remap_vec(t);
        }
    }
}

fn insert_sorted_unique(vec: &mut Vec<u32>, doc_id: u32) -> bool {
    if let Err(pos) = vec.binary_search(&doc_id) {
        vec.insert(pos, doc_id);
        true
    } else {
        false
    }
}

fn remove_sorted(vec: &mut Vec<u32>, doc_id: u32) -> bool {
    if let Ok(pos) = vec.binary_search(&doc_id) {
        vec.remove(pos);
        if vec.is_empty() || (vec.capacity() > 64 && vec.len().saturating_mul(4) <= vec.capacity())
        {
            vec.shrink_to_fit();
        }
        true
    } else {
        false
    }
}

fn insert_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) -> Result<()> {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            insert_sorted_unique(map.entry(s.clone()).or_default(), doc_id);
            Ok(())
        }
        (FieldIndex::Numeric(map), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => {
            let n = v
                .as_f64()
                .ok_or_else(|| Error::InvalidArgument("payload field type mismatch".into()))?;
            let ord = OrderedNumeric::new(n)?;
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
        _ => Err(Error::InvalidArgument("payload field type mismatch".into())),
    }
}

fn remove_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) -> usize {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            let mut removed = 0usize;
            if let Some(list) = map.get_mut(s) {
                removed = usize::from(remove_sorted(list, doc_id));
                if list.is_empty() {
                    map.remove(s);
                }
            }
            removed
        }
        (FieldIndex::Numeric(map), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => {
            let mut removed = 0usize;
            if let Some(n) = v.as_f64()
                && let Ok(ord) = OrderedNumeric::new(n)
                && let Some(list) = map.get_mut(&ord)
            {
                removed = usize::from(remove_sorted(list, doc_id));
                if list.is_empty() {
                    map.remove(&ord);
                }
            }
            removed
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => {
            usize::from(remove_sorted(&mut buckets[usize::from(*b)], doc_id))
        }
        (FieldIndex::TagSet(map), PayloadValue::TagSet(tags)) => {
            let mut removed = 0usize;
            for tag in tags {
                if let Some(list) = map.get_mut(tag) {
                    removed += usize::from(remove_sorted(list, doc_id));
                    if list.is_empty() {
                        map.remove(tag);
                    }
                }
            }
            removed
        }
        _ => 0,
    }
}
