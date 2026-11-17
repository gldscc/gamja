//! Drain-only evacuation: preserve every logical row and copy only locators on the removed member.
use crate::{Pool, blob::gc as native};
use model::{Error, Result};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    tree::{BulkBuilder, BulkEstimate, Tree},
};
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub copied_chunks: u64,
    pub copied_bytes: u64,
    pub rows: u64,
    pub generation: u64,
}
pub fn remove(
    pool: &Pool,
    device: u32,
    mut progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    let store = pool.raw_store();
    store.maintenance(|session| {
        let _memory = session.reserve_memory(6 * 1024 * 1024)?;
        session.group().exclude_device(device)?;
        let source = session.snapshot()?;
        let mut estimate = BulkEstimate::default();
        let mut total = 0u64;
        let mut chunks = 0u64;
        let mut rows = source.try_clone()?.export(None)?;
        while let Some(row) = rows.next_row()? {
            estimate.add(row.key().len(), row.value().len())?;
            if let Some((a, n)) =
                crate::blob::NativeBlob::payload_reference(row.key(), row.value())?
                && a.device == device
            {
                total = total
                    .checked_add(n as u64)
                    .ok_or(Error::InvalidArgument("evacuation size overflow"))?;
                chunks += 1;
            }
            if estimate.entries().is_multiple_of(256) {
                progress(0, 0)?;
            }
        }
        drop(rows);
        let per = SEGMENT_BYTES - PAGE_BYTES as u64;
        let needed = estimate
            .pages_upper_bound()?
            .div_ceil(per / PAGE_BYTES as u64)
            + (total + chunks * PAGE_BYTES as u64)
                .div_ceil(per - ::blob::chunking::MAX_BYTES as u64)
            + 2;
        if session.group().empty_segment_capacity(per as usize)? < needed {
            return Err(Error::ResourceExhausted(
                "insufficient destination extents for evacuation and COW rewrite".into(),
            ));
        }
        let mut builder = BulkBuilder::new();
        let mut stats = Stats::default();
        let mut rows = source.try_clone()?.export(None)?;
        progress(0, total)?;
        while let Some(row) = rows.next_row()? {
            if row.key() == b"\x80pool/gc/relocation-cursor" {
                continue;
            }
            let mut value = None;
            if row.key().starts_with(&native::kind_prefix(native::LOCATOR)) {
                let (dataset, handle) = native::decode_locator(row.key())?;
                let mut locator = native::Locator::decode(dataset, handle, row.value())?;
                if locator.address.device == device {
                    let encoded = native::encoded_chunk(&source, locator)?;
                    locator.address = session.group().append_bytes(&encoded)?;
                    stats.copied_chunks += 1;
                    stats.copied_bytes += encoded.len() as u64;
                    value = Some(locator.encode());
                    progress(stats.copied_bytes, total)?;
                }
            }
            builder.push(
                session.group(),
                row.key(),
                value.as_ref().map_or(row.value(), |v| v.as_slice()),
            )?;
            stats.rows += 1;
            if stats.rows.is_multiple_of(256) {
                progress(stats.copied_bytes, total)?;
            }
        }
        let tree = builder.finish(session.group())?;
        drop(rows);
        drop(source);
        session.group().commit(tree.root())?;
        stats.generation = session.group().finish_remove_device(device, |reader| {
            let mut cursor = Tree::new(reader.root()).cursor(None)?;
            while let Some((key, value)) = cursor.next(reader)? {
                if let Some((a, _)) = crate::blob::NativeBlob::payload_reference(&key, &value)?
                    && a.device == device
                {
                    return Err(Error::Corruption(
                        "payload still references retiring device".into(),
                    ));
                }
            }
            Ok(())
        })?;
        Ok(stats)
    })
}
