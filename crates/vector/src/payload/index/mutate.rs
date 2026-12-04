//! Schema definition, document upsert/removal, and posting maintenance for [`PayloadIndex`].

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

use super::super::{PayloadFieldType, PayloadValue};
use super::{FieldIndex, OrderedNumeric, PayloadIndex};
use crate::{Error, Result};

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
        if name.is_empty() {
            return Err(Error::InvalidArgument(
                "payload field name cannot be empty".into(),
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
        self.fields
            .insert(Arc::<str>::from(name), FieldIndex::new(field_type));
        Ok(())
    }

    /// Inserts or replaces all indexed payload attributes for `doc_id`.
    pub fn upsert_doc(&mut self, doc_id: u32, attrs: &[(&str, PayloadValue)]) -> Result<()> {
        let mut validated: Vec<(&str, PayloadValue)> = Vec::with_capacity(attrs.len());
        let mut seen_fields: HashMap<&str, PayloadFieldType> = HashMap::with_capacity(attrs.len());

        for (field_name, value) in attrs {
            if field_name.is_empty() {
                return Err(Error::InvalidArgument(
                    "payload field name cannot be empty".into(),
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
        _ => Err(Error::InvalidArgument("payload field type mismatch".into())),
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
