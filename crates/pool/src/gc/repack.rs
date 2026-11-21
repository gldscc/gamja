//! Rewrite the current KV tree without changing any application references.
use super::{Pool, sweep_indexed};
use model::{Error, Result};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    device::CollectionStats,
    tree::{BulkBuilder, BulkEstimate},
};

/// Requires a drained owner. A generation with exactly the same logical rows
/// is durable before the old tree's segments are made reusable.
pub fn repack_indexed(pool: &Pool) -> Result<CollectionStats> {
    model::io::with_class(model::io::Class::Background, || {
        sweep_indexed(pool)?;
        pool.raw_store().maintenance(|session| {
            let source = session.snapshot()?;
            let mut rows = source.try_clone()?.export(None)?;
            let mut estimate = BulkEstimate::default();
            while let Some(row) = rows.next_row()? {
                estimate.add(row.key().len(), row.value().len())?;
            }
            drop(rows);
            let pages = estimate.pages_upper_bound()?;
            if pages == 0 {
                return Ok(());
            }
            let per_extent = SEGMENT_BYTES / PAGE_BYTES as u64 - 1;
            let bytes = pages.min(per_extent) as usize * PAGE_BYTES;
            if session.group().empty_segment_capacity(bytes)? < pages.div_ceil(per_extent) {
                return Err(Error::ResourceExhausted(
                    "insufficient empty extents for index repack".into(),
                ));
            }
            let _memory = session.reserve_memory(volume::tree::WORKING_BYTES)?;
            session.group().seal_metadata_segments()?;
            let mut rows = source.export(None)?;
            let mut builder = BulkBuilder::new();
            while let Some(row) = rows.next_row()? {
                builder.push(session.group(), row.key(), row.value())?;
            }
            drop(rows);
            let rewritten = builder.finish(session.group())?;
            session.group().commit(rewritten.root())?;
            Ok(())
        })?;
        sweep_indexed(pool)
    })
}
