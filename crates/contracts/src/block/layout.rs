use super::{MAX_BLOCK_IO_BYTES, MAX_STRIPE_LANES, SECTOR_BYTES, VolumeId, checked_end};
use crate::routing::ShardId;
use model::{Error, Result};

/// A fixed, volume-qualified layout. Physical owners belong to the active routing map.
pub struct VolumeLayout {
    volume: VolumeId,
    size: u64,
    stripe_bytes: u64,
    stripe_shift: u32,
    lane_shift: u32,
    shards: Box<[ShardId]>,
}

/// Compact bytes owned by one lane of a striped volume, including the final partial stripe.
pub fn stripe_lane_bytes(size: u64, stripe_bytes: u64, lanes: usize, lane: usize) -> Option<u64> {
    if stripe_bytes == 0 || lane >= lanes {
        return None;
    }
    let stripes = size / stripe_bytes;
    let lanes = lanes as u64;
    let complete = stripes / lanes * stripe_bytes;
    let extra = match (lane as u64).cmp(&(stripes % lanes)) {
        std::cmp::Ordering::Less => stripe_bytes,
        std::cmp::Ordering::Equal => size % stripe_bytes,
        std::cmp::Ordering::Greater => 0,
    };
    Some(complete + extra)
}

impl VolumeLayout {
    pub fn new(
        volume: VolumeId,
        size: u64,
        stripe_bytes: u64,
        shards: Vec<ShardId>,
    ) -> Result<Self> {
        volume.validate()?;
        if !stripe_bytes.is_power_of_two()
            || stripe_bytes < SECTOR_BYTES as u64
            || !size.is_multiple_of(SECTOR_BYTES as u64)
            || size / stripe_bytes < 2
        {
            return Err(Error::InvalidArgument("invalid striped block geometry"));
        }
        if !(2..=MAX_STRIPE_LANES).contains(&shards.len()) || !shards.len().is_power_of_two() {
            return Err(Error::InvalidArgument("invalid block stripe lane count"));
        }
        for (lane, shard) in shards.iter().enumerate() {
            if shards[..lane].contains(shard) {
                return Err(Error::InvalidArgument(
                    "block stripe lanes must use distinct shards",
                ));
            }
        }
        Ok(Self {
            volume,
            size,
            stripe_bytes,
            stripe_shift: stripe_bytes.trailing_zeros(),
            lane_shift: shards.len().trailing_zeros(),
            shards: shards.into_boxed_slice(),
        })
    }

    pub fn volume(&self) -> VolumeId {
        self.volume
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn stripe_bytes(&self) -> u64 {
        self.stripe_bytes
    }

    pub fn shards(&self) -> &[ShardId] {
        &self.shards
    }

    pub fn active_shards(&self) -> &[ShardId] {
        let used = self
            .size
            .div_ceil(self.stripe_bytes)
            .min(self.shards.len() as u64);
        &self.shards[..used as usize]
    }

    /// The reservation to provision at this shard. Zero means an inactive lane.
    pub fn shard_bytes(&self, shard: ShardId) -> Option<u64> {
        let lane = self
            .shards
            .iter()
            .position(|candidate| *candidate == shard)?;
        stripe_lane_bytes(self.size, self.stripe_bytes, self.shards.len(), lane)
    }

    /// Split at stripe and I/O bounds without allocating a segment list.
    pub fn segments(&self, offset: u64, bytes: usize) -> Result<Segments<'_>> {
        self.segments_with_limit(offset, bytes, MAX_BLOCK_IO_BYTES)
    }

    pub fn segments_with_limit(
        &self,
        offset: u64,
        bytes: usize,
        max_io_bytes: usize,
    ) -> Result<Segments<'_>> {
        let end = checked_end(self.size, offset, bytes)?;
        if max_io_bytes == 0
            || max_io_bytes > MAX_BLOCK_IO_BYTES
            || !max_io_bytes.is_multiple_of(SECTOR_BYTES)
        {
            return Err(Error::InvalidArgument("invalid block transfer limit"));
        }
        Ok(Segments {
            layout: self,
            next: offset,
            end,
            buffer_offset: 0,
            max_io_bytes: max_io_bytes as u64,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSpan {
    pub shard: ShardId,
    pub offset: u64,
    pub len: usize,
    pub buffer_offset: usize,
}

pub struct Segments<'a> {
    layout: &'a VolumeLayout,
    next: u64,
    end: u64,
    buffer_offset: usize,
    max_io_bytes: u64,
}

impl Iterator for Segments<'_> {
    type Item = BlockSpan;

    fn next(&mut self) -> Option<BlockSpan> {
        if self.next == self.end {
            return None;
        }
        let layout = self.layout;
        let stripe = self.next >> layout.stripe_shift;
        let within_stripe = self.next & (layout.stripe_bytes - 1);
        let lane = (stripe & (layout.shards.len() - 1) as u64) as usize;
        let len = (self.end - self.next)
            .min(layout.stripe_bytes - within_stripe)
            .min(self.max_io_bytes) as usize;
        let span = BlockSpan {
            shard: layout.shards[lane],
            offset: ((stripe >> layout.lane_shift) << layout.stripe_shift) | within_stripe,
            len,
            buffer_offset: self.buffer_offset,
        };
        self.next += len as u64;
        self.buffer_offset += len;
        Some(span)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_stripes_use_compact_owner_offsets_and_exact_reservations() {
        let unit = SECTOR_BYTES as u64;
        let volume = VolumeLayout::new(
            VolumeId([2; 16]),
            9 * unit,
            2 * unit,
            vec![ShardId(2), ShardId(7)],
        )
        .unwrap();
        let spans: Vec<_> = volume.segments(unit, SECTOR_BYTES * 8).unwrap().collect();
        assert_eq!(
            spans,
            [
                BlockSpan {
                    shard: ShardId(2),
                    offset: unit,
                    len: SECTOR_BYTES,
                    buffer_offset: 0
                },
                BlockSpan {
                    shard: ShardId(7),
                    offset: 0,
                    len: SECTOR_BYTES * 2,
                    buffer_offset: SECTOR_BYTES
                },
                BlockSpan {
                    shard: ShardId(2),
                    offset: 2 * unit,
                    len: SECTOR_BYTES * 2,
                    buffer_offset: SECTOR_BYTES * 3
                },
                BlockSpan {
                    shard: ShardId(7),
                    offset: 2 * unit,
                    len: SECTOR_BYTES * 2,
                    buffer_offset: SECTOR_BYTES * 5
                },
                BlockSpan {
                    shard: ShardId(2),
                    offset: 4 * unit,
                    len: SECTOR_BYTES,
                    buffer_offset: SECTOR_BYTES * 7
                },
            ]
        );
        assert_eq!(volume.shard_bytes(ShardId(2)), Some(5 * unit));
        assert_eq!(volume.shard_bytes(ShardId(7)), Some(4 * unit));
        assert!(volume.segments(unit, 0).is_err());
        assert!(volume.segments(unit * 9, SECTOR_BYTES).is_err());
        assert!(volume.segments(1, SECTOR_BYTES).is_err());
        assert!(volume.segments(!(unit - 1), SECTOR_BYTES).is_err());
        assert!(
            VolumeLayout::new(
                VolumeId([2; 16]),
                unit * 4,
                unit,
                vec![ShardId(2), ShardId(2)]
            )
            .is_err()
        );
        let smaller: Vec<_> = volume
            .segments_with_limit(0, SECTOR_BYTES * 3, SECTOR_BYTES)
            .unwrap()
            .collect();
        assert_eq!(smaller.len(), 3);
        assert_eq!(smaller[1].shard, ShardId(2));
        assert_eq!(smaller[2].shard, ShardId(7));
    }
}
