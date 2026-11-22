//! Rewrite the current KV tree without changing any application references.
use super::{Pool, sweep_indexed};
use model::{Error, Result};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    device::{CollectionStats, Group},
    transaction::Export,
    tree::{BulkBuilder, Tree},
};

/// Requires a drained owner. A generation with exactly the same logical rows
/// is durable before the old tree's segments are made reusable.
pub fn repack_indexed(pool: &Pool) -> Result<CollectionStats> {
    model::io::with_class(model::io::Class::Background, || {
        sweep_indexed(pool)?;
        pool.raw_store().maintenance(|session| {
            let source = session.snapshot()?;
            let Some(root) = source.root() else {
                return Ok(());
            };
            let _memory = session.reserve_memory(volume::tree::WORKING_BYTES)?;
            let tree = Tree::new(Some(root));
            let (full_pages, partial_pages) = tree.rewrite_page_bounds(&source, root)?;
            let full = fits(session.group(), full_pages)?;
            if !full && !fits(session.group(), partial_pages)? {
                return Err(Error::ResourceExhausted(
                    "insufficient empty extents to repack the index root extent".into(),
                ));
            }
            session.group().seal_metadata_segments()?;
            let rewritten = if full {
                let mut rows = Export::from_snapshot(&source, None)?;
                let mut builder = BulkBuilder::new();
                while let Some(row) = rows.next_row()? {
                    builder.push(session.group(), row.key(), row.value())?;
                }
                builder.finish(session.group())?
            } else {
                tree.rewrite_extent(&source, session.group(), root)?
            };
            drop(source);
            session.group().commit(rewritten.root())?;
            Ok(())
        })?;
        sweep_indexed(pool)
    })
}

fn fits(group: &Group, pages: u64) -> Result<bool> {
    let per_extent = SEGMENT_BYTES / PAGE_BYTES as u64 - 1;
    let bytes = pages.min(per_extent) as usize * PAGE_BYTES;
    Ok(group.empty_segment_capacity(bytes)? >= pages.div_ceil(per_extent))
}
