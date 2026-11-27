//! Direct block I/O from a frontend's immutable route snapshot.

use contracts::{
    block::{
        Access, Attachment, BlockOwner, BlockSpan, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeLayout,
        flush_after_write_error,
    },
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use model::{Error, Result};
use std::sync::Arc;

pub struct BlockRoute {
    pub owner_epoch: OwnerEpoch,
    pub owner: Arc<dyn BlockOwner>,
}

pub struct RoutedBlockSpan<'a> {
    pub span: BlockSpan,
    pub access: Access,
    pub owner: &'a dyn BlockOwner,
}

pub struct BlockFrontend {
    layout: VolumeLayout,
    routes: Arc<OwnerMap<BlockRoute>>,
    attachment: Attachment,
    max_io_bytes: usize,
}

impl BlockFrontend {
    pub fn new(
        layout: VolumeLayout,
        routes: Arc<OwnerMap<BlockRoute>>,
        attachment: Attachment,
    ) -> Result<Self> {
        attachment.validate()?;
        let mut max_io_bytes = MAX_BLOCK_IO_BYTES;
        for &shard in layout.active_shards() {
            let route = routes.get(shard).ok_or_else(|| {
                Error::Conflict("block volume has no active route for a shard".into())
            })?;
            let limit = route.owner.max_io_bytes();
            if route.owner_epoch.0 == 0 || limit == 0 || !limit.is_multiple_of(SECTOR_BYTES) {
                return Err(Error::InvalidArgument(
                    "invalid block route epoch or transfer limit",
                ));
            }
            max_io_bytes = max_io_bytes.min(limit);
        }
        Ok(Self {
            layout,
            routes,
            attachment,
            max_io_bytes,
        })
    }

    pub fn map_epoch(&self) -> u64 {
        self.routes.epoch()
    }

    pub fn layout(&self) -> &VolumeLayout {
        &self.layout
    }

    /// Schedulers can fan out these borrowed spans within their existing I/O budget.
    pub fn plan(
        &self,
        offset: u64,
        bytes: usize,
    ) -> Result<impl Iterator<Item = RoutedBlockSpan<'_>>> {
        for &shard in self.layout.active_shards() {
            if self.routes.get(shard).is_none() {
                return Err(Error::Conflict(
                    "block volume has no active route for a shard".into(),
                ));
            }
        }
        let spans = self
            .layout
            .segments_with_limit(offset, bytes, self.max_io_bytes)?;
        Ok(spans.filter_map(|span| {
            let (access, owner) = self.target(span.shard)?;
            Some(RoutedBlockSpan {
                span,
                access,
                owner,
            })
        }))
    }

    /// Wait for completion of preceding requests before dispatching this barrier.
    pub fn flush_targets(&self) -> impl Iterator<Item = (Access, &dyn BlockOwner)> {
        self.layout
            .active_shards()
            .iter()
            .copied()
            .filter_map(|shard| self.target(shard))
    }

    pub fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        for io in self.plan(offset, output.len())? {
            io.owner.read(
                io.access,
                io.span.offset,
                &mut output[io.span.buffer_offset..][..io.span.len],
            )?;
        }
        Ok(())
    }

    pub fn write(&self, offset: u64, input: &[u8]) -> Result<()> {
        self.mutate(offset, input.len(), |io| {
            io.owner.write(
                io.access,
                io.span.offset,
                &input[io.span.buffer_offset..][..io.span.len],
            )
        })
    }

    /// Finish earlier writes before submitting. Every active owner participates in the barrier.
    pub fn write_and_flush(&self, offset: u64, input: &[u8]) -> Result<()> {
        if let Some(io) = self.plan(offset, input.len())?.next()
            && io.span.len == input.len()
        {
            io.owner.write_and_flush(io.access, io.span.offset, input)?;
            for (access, owner) in self
                .flush_targets()
                .filter(|(access, _)| access.shard != io.access.shard)
            {
                owner.flush(access).map_err(flush_after_write_error)?;
            }
            return Ok(());
        }
        self.write(offset, input)?;
        self.flush().map_err(flush_after_write_error)
    }

    pub fn discard(&self, offset: u64, bytes: usize) -> Result<()> {
        self.mutate(offset, bytes, |io| {
            io.owner.discard(io.access, io.span.offset, io.span.len)
        })
    }

    /// The caller must wait for all preceding writes before starting this barrier.
    pub fn flush(&self) -> Result<()> {
        for (access, owner) in self.flush_targets() {
            owner.flush(access)?;
        }
        Ok(())
    }

    fn mutate(
        &self,
        offset: u64,
        bytes: usize,
        mut execute: impl FnMut(RoutedBlockSpan<'_>) -> Result<()>,
    ) -> Result<()> {
        for (accepted, io) in self.plan(offset, bytes)?.enumerate() {
            if let Err(error) = execute(io) {
                return if accepted == 0 {
                    Err(error)
                } else {
                    Err(Error::OutcomeUnknown(format!(
                        "{accepted} block spans committed before another span failed: {error}"
                    )))
                };
            }
        }
        Ok(())
    }

    fn target(&self, shard: ShardId) -> Option<(Access, &dyn BlockOwner)> {
        let route = self.routes.get(shard)?;
        Some((
            Access {
                volume: self.layout.volume(),
                shard,
                owner_epoch: route.owner_epoch,
                attachment: self.attachment,
            },
            route.owner.as_ref(),
        ))
    }
}

#[cfg(test)]
mod tests;
