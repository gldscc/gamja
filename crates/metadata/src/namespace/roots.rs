use crate::{MetadataStore, error::*, format::*};
use model::*;
use std::ops::Bound;

impl MetadataStore {
    /// Snapshot enumeration for an externally exclusive maintenance session.
    pub fn scan_roots(
        &self,
        after: Option<(DatasetId, String)>,
        limit: usize,
    ) -> Result<Vec<CommittedObject>> {
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument(
                "root batch must contain 1..=128 entries",
            ));
        }
        let cursor = after
            .as_ref()
            .map(|(dataset, key)| object_key(*dataset, key))
            .transpose()?;
        let lower = cursor.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(OBJECTS).map_err(backend)?;
        let mut result = Vec::with_capacity(limit);
        for row in table
            .range::<&[u8]>((lower, Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (k, v) = row.map_err(backend)?;
            let key = k.value();
            if key.len() < 9 || key.len() > 4104 {
                return Err(corrupt("invalid namespace key"));
            }
            let mut cursor = binary::ByteCursor::new(key);
            let dataset = DatasetId(cursor.read_u64_be()?);
            let name = std::str::from_utf8(cursor.remaining())
                .map_err(|_| corrupt("invalid namespace key encoding"))?;
            result.push(decode_object(v.value(), dataset, name)?);
        }
        Ok(result)
    }
}

/// Stream current namespace receipts from a caller's fixed root without opening another snapshot.
/// Operation and publication history intentionally does not keep historical bodies alive.
pub fn visit_snapshot_receipts(
    transaction: &kv::ReadTransaction,
    emit: &mut dyn FnMut(PreparedReceipt) -> Result<()>,
) -> Result<()> {
    let system = transaction.open_table(SYSTEM).map_err(backend)?;
    if system
        .get("schema_version")
        .map_err(backend)?
        .map(|value| value.value())
        != Some(SCHEMA_VERSION)
    {
        return Err(corrupt("unsupported metadata snapshot schema"));
    }
    if system
        .get("object_publication_version")
        .map_err(backend)?
        .map(|value| value.value())
        != Some(1)
    {
        return Err(corrupt("unsupported metadata publication feature"));
    }
    let table = transaction.open_table(OBJECTS).map_err(backend)?;
    let mut count = 0u64;
    for row in table.iter().map_err(backend)? {
        let (key, value) = row.map_err(backend)?;
        let key = key.value();
        if key.len() < 9 || key.len() > 8 + MAX_KEY_BYTES {
            return Err(corrupt("invalid namespace root key"));
        }
        let mut cursor = binary::ByteCursor::new(key);
        let dataset = DatasetId(cursor.read_u64_be()?);
        let name = std::str::from_utf8(cursor.remaining())
            .map_err(|_| corrupt("invalid namespace root encoding"))?;
        let object = decode_object(value.value(), dataset, name)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("namespace root row count overflow"))?;
        emit(object.receipt)?;
    }
    if count != table.len().map_err(backend)? {
        return Err(corrupt("namespace root row count mismatch"));
    }
    Ok(())
}
