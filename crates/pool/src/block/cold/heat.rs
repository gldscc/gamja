use contracts::block::VolumeId;
use model::Result;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use volume::{SEGMENT_BYTES, Store, budget::MemoryLease};

const SLOTS: usize = 256;
const COUNT_BITS: u32 = 16;
const COUNT_MASK: u64 = (1 << COUNT_BITS) - 1;

/// Collisions can keep a segment hot for longer. They never influence reachability.
pub(super) struct Heat {
    slots: Box<[AtomicU64]>,
    patterns: Option<Box<[AtomicU64]>>,
    started: Instant,
    idle: u64,
    _memory: MemoryLease,
}

impl Heat {
    pub(super) fn new(store: &Store, idle: u64, adaptive: bool) -> Result<Self> {
        let tables = if adaptive { 2 } else { 1 };
        let memory = store.reserve_memory(tables * SLOTS * std::mem::size_of::<AtomicU64>())?;
        let slots = || (0..SLOTS).map(|_| AtomicU64::new(0)).collect();
        Ok(Self {
            slots: slots(),
            patterns: adaptive.then(slots),
            started: Instant::now(),
            idle,
            _memory: memory,
        })
    }

    fn generation(&self) -> u64 {
        self.started.elapsed().as_secs().saturating_add(1)
    }

    fn segment_key(volume: VolumeId, offset: u64) -> u64 {
        let left = u64::from_le_bytes(volume.0[..8].try_into().expect("volume prefix"));
        let right = u64::from_le_bytes(volume.0[8..].try_into().expect("volume suffix"));
        (left ^ right.rotate_left(23) ^ (offset / SEGMENT_BYTES))
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    fn index(key: u64) -> usize {
        (key >> (64 - SLOTS.trailing_zeros())) as usize
    }

    pub(super) fn read(&self, volume: VolumeId, offset: u64, bytes: usize) {
        let Some(patterns) = &self.patterns else {
            return;
        };
        if bytes == 0 {
            return;
        }
        let end = offset.saturating_add(bytes as u64);
        let last = (end - 1) / SEGMENT_BYTES;
        for segment in offset / SEGMENT_BYTES..=last {
            let base = segment * SEGMENT_BYTES;
            let local_start = offset.saturating_sub(base);
            let local_end = (end - base).min(SEGMENT_BYTES);
            let key = Self::segment_key(volume, base);
            let tag = ((key >> 32) & 0xffff) << 32;
            let slot = &patterns[Self::index(key)];
            let _ = slot.try_update(Relaxed, Relaxed, |old| {
                let same = old >> 48 != 0 && (old & (0xffff << 32)) == tag;
                let last_end = (old & 0xffff) * 4096;
                let mut random = if same { (old >> 16) & 0xff } else { 0 };
                let mut sequential = if same { (old >> 24) & 0xff } else { 0 };
                if random + sequential >= 64 {
                    random >>= 1;
                    sequential >>= 1;
                }
                if local_end - local_start >= 32 * 1024 || (same && local_start == last_end) {
                    sequential += 1;
                } else if local_end - local_start <= 4096 {
                    random += 1;
                }
                Some((1 << 48) | tag | (sequential << 24) | (random << 16) | (local_end / 4096))
            });
        }
    }

    pub(super) fn frame_bytes(&self, volume: VolumeId, offset: u64) -> usize {
        let Some(patterns) = &self.patterns else {
            return 16384;
        };
        let key = Self::segment_key(volume, offset);
        let value = patterns[Self::index(key)].load(Relaxed);
        if value >> 48 == 0 || (value >> 32) & 0xffff != (key >> 32) & 0xffff {
            return 16384;
        }
        let random = (value >> 16) & 0xff;
        let sequential = (value >> 24) & 0xff;
        if random >= 4 && random >= 2 * sequential {
            4096
        } else if sequential >= 4 && sequential >= 2 * random {
            65536
        } else {
            16384
        }
    }

    pub(super) fn access(&self, volume: VolumeId, offset: u64, bytes: usize) {
        if bytes == 0 || self.idle == 0 {
            return;
        }
        let now = self.generation();
        let last = offset.saturating_add(bytes as u64 - 1) / SEGMENT_BYTES;
        for segment in offset / SEGMENT_BYTES..=last {
            let key = Self::segment_key(volume, segment * SEGMENT_BYTES);
            let _ = self.slots[Self::index(key)]
                .try_update(Relaxed, Relaxed, |previous| {
                    let generation = previous >> COUNT_BITS;
                    let count = previous & COUNT_MASK;
                    let count = if now.saturating_sub(generation) >= self.idle {
                        1
                    } else {
                        (count + 1).min(COUNT_MASK)
                    };
                    Some((now.max(generation) << COUNT_BITS) | count)
                })
                .ok();
        }
    }

    pub(super) fn eligible(&self, volume: VolumeId, offset: u64) -> bool {
        if self.idle == 0 {
            return true;
        }
        let value = self.slots[Self::index(Self::segment_key(volume, offset))].load(Relaxed);
        let last = value >> COUNT_BITS;
        let count = (value & COUNT_MASK).max(1);
        // A frequently accessed segment cools more slowly, with bounded decay.
        let cooldown = self.idle * (1 + u64::from(count.ilog2() / 4));
        last == 0 || self.generation().saturating_sub(last) >= cooldown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_marks_a_logical_segment_without_writing_metadata() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let pool = crate::Pool::create_image(
            tmp.path().join("pool.img"),
            256 << 20,
            volume::Limits::default(),
        )?;
        let store = pool.raw_store();
        let before = store.generation()?;
        let tracker = Heat::new(&store, 1, true)?;
        let id = VolumeId([5; 16]);
        assert!(tracker.eligible(id, 0));
        tracker.access(id, 4096, 4096);
        tracker.access(id, 8192, 4096);
        assert!(!tracker.eligible(id, 0));
        assert!(!tracker.eligible(id, SEGMENT_BYTES - 4096));
        assert!(tracker.eligible(id, SEGMENT_BYTES));
        for index in [0, 5, 9, 14] {
            tracker.read(id, index * 4096, 4096);
            tracker.read(id, SEGMENT_BYTES + index * 65536, 65536);
        }
        assert_eq!(tracker.frame_bytes(id, 0), 4096);
        assert_eq!(tracker.frame_bytes(id, SEGMENT_BYTES), 65536);
        assert_eq!(store.generation()?, before);
        Ok(())
    }
}
