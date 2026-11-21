//! Prepare a checkpoint cut when the live latest-key table also contains later approvals.
use super::{Cursor, Extent, Index, ProjectedCheckpoint, corrupt, decode, live};
use crate::{Error, Result, journal::BUFFER_CHARGE};
use std::sync::atomic::Ordering;

impl Index {
    pub(super) fn ordered_projection(
        &self,
        start: Cursor,
        end: u64,
    ) -> Result<Option<ProjectedCheckpoint>> {
        let maximum = 2 * (end - start.sequence) as usize;
        let memory = match self
            .shard
            .store
            .reserve_memory(maximum * size_of::<(live::Key, Option<Extent>)>())
        {
            Ok(memory) => memory,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let _scratch = match self.shard.store.reserve_memory(BUFFER_CHARGE) {
            Ok(memory) => memory,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut edits: Vec<(live::Key, Option<Extent>)> = Vec::new();
        if edits.try_reserve_exact(maximum).is_err() {
            return Ok(None);
        }
        let end = self.shard.walk_checkpoint(start, end, |record| {
            for (key, extent) in decode(record)?.into_iter().flatten() {
                if key.len() > live::KEY_BYTES {
                    return Err(corrupt("checkpoint key exceeds the live index bound"));
                }
                match edits.binary_search_by(|(old, _)| old.as_slice().cmp(key)) {
                    Ok(index) => edits[index].1 = extent,
                    Err(index) => edits.insert(index, (live::Key::new(key), extent)),
                }
            }
            Ok(())
        })?;
        let cost = edits
            .iter()
            .fold(self.shard.checkpoint_cost(), |cost, (key, extent)| {
                cost + self.projection_edit_cost(key, *extent)
            });
        cost.check(self.shard.store.limits().write_limit())?;
        self.ordered_checkpoint_preparations
            .fetch_add(1, Ordering::Relaxed);
        Ok(Some(ProjectedCheckpoint {
            owner: self.shard.owner,
            start,
            end,
            edits,
            cost,
            _memory: memory,
        }))
    }
}
