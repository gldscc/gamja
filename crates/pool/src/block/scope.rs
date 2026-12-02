//! Cache a decoded block fence against the exact immutable Store root that supplied it.
use super::{Access, NativeBlockShard, Scope, State, VolumeId};
use arc_swap::ArcSwapOption;
use model::{CachePadded, Error, Result};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct ScopeCache {
    entry: CachePadded<ArcSwapOption<Entry>>,
}

#[derive(Clone, Copy)]
struct Entry {
    generation: u64,
    volume: VolumeId,
    state: State,
}

impl NativeBlockShard {
    /// Both journal adapters hold their request gate across this check and the I/O.
    pub(super) fn checked_journal_scope(&self, access: Access) -> Result<(Scope, u64)> {
        let scope = self.access_scope(access)?;
        let cached = self.scope_cache.entry.load();
        let cached_entry = cached.as_deref().copied();
        let read = match cached_entry.filter(|entry| entry.volume == access.volume) {
            Some(entry) => self
                .store
                .get_if_gen_changed(scope.key(), entry.generation)?,
            None => {
                let view = self.store.snapshot()?;
                Some((view.generation(), view.get(scope.key())?))
            }
        };
        let state = match read {
            None => {
                cached_entry
                    .ok_or_else(|| Error::Corruption("missing cached block scope".into()))?
                    .state
            }
            Some((generation, value)) => {
                let state = self.load_state(value)?;
                let next = Arc::new(Entry {
                    generation,
                    volume: access.volume,
                    state,
                });
                // A concurrent reader can still finish on an older immutable root.
                self.scope_cache.entry.rcu(|current| {
                    if current
                        .as_ref()
                        .is_none_or(|entry| entry.generation <= generation)
                    {
                        Some(Arc::clone(&next))
                    } else {
                        current.clone()
                    }
                });
                state
            }
        };
        state.check_access(access)?;
        Ok((scope, state.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pool;
    use contracts::{
        block::{Attachment, BlockOwner, SECTOR_BYTES},
        routing::{OwnerEpoch, ShardId},
    };
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use volume::Limits;

    #[test]
    fn scope_cache_is_cache_line_padded_and_wait_free_under_concurrent_access_and_fencing()
    -> Result<()> {
        assert_eq!(std::mem::align_of::<ScopeCache>(), model::CACHE_LINE_ALIGN);
        assert!(std::mem::size_of::<ScopeCache>() >= model::CACHE_LINE_ALIGN);

        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("scope-stress.img"),
            64 << 20,
            Limits::default(),
        )?;
        let shard = ShardId(3);
        let owner = Arc::new(NativeBlockShard::new(pool.raw_store(), shard));
        let epoch = OwnerEpoch(1);
        let vol_a = VolumeId([1; 16]);
        let vol_b = VolumeId([2; 16]);
        let att_a1 = Attachment {
            generation: 1,
            writer: [11; 16],
        };
        let att_a2 = Attachment {
            generation: 2,
            writer: [12; 16],
        };
        let att_b1 = Attachment {
            generation: 1,
            writer: [21; 16],
        };
        owner.create_volume(vol_a, epoch, 8 * SECTOR_BYTES as u64)?;
        owner.attach(vol_a, epoch, att_a1)?;
        owner.create_volume(vol_b, epoch, 16 * SECTOR_BYTES as u64)?;
        owner.attach(vol_b, epoch, att_b1)?;

        let access_a1 = Access {
            volume: vol_a,
            shard,
            owner_epoch: epoch,
            attachment: att_a1,
        };
        let access_a2 = Access {
            volume: vol_a,
            shard,
            owner_epoch: epoch,
            attachment: att_a2,
        };
        let access_b1 = Access {
            volume: vol_b,
            shard,
            owner_epoch: epoch,
            attachment: att_b1,
        };

        // Prime cache and verify concurrent wait-free hits across two volumes + generation bumps.
        let barrier = Barrier::new(7);
        let fenced = AtomicBool::new(false);
        let checks = AtomicUsize::new(0);
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(7);
            for tid in 0..6usize {
                let owner = Arc::clone(&owner);
                let barrier = &barrier;
                let fenced = &fenced;
                let checks = &checks;
                handles.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    for iter in 0..64 {
                        let (_, b_bytes) = owner.checked_journal_scope(access_b1)?;
                        assert_eq!(b_bytes, 16 * SECTOR_BYTES as u64);
                        let was_fenced = fenced.load(Ordering::Acquire);
                        match owner.checked_journal_scope(access_a1) {
                            Ok((_, a_bytes)) => {
                                assert_eq!(a_bytes, 8 * SECTOR_BYTES as u64);
                                assert!(
                                    !was_fenced,
                                    "stale attachment accepted after fence completed"
                                );
                            }
                            Err(Error::Unauthorized | Error::Conflict(_)) => {}
                            Err(other) => return Err(other),
                        }
                        if (tid + iter) % 3 == 0 {
                            let _ = owner.checked_journal_scope(access_a2);
                        }
                        checks.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                }));
            }
            {
                let owner = Arc::clone(&owner);
                let barrier = &barrier;
                let fenced = &fenced;
                handles.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    // Advance store generation with writes, then fence att_a1 -> att_a2.
                    for sector in 0..4u64 {
                        owner.write(
                            access_b1,
                            sector * SECTOR_BYTES as u64,
                            &[0x3c; SECTOR_BYTES],
                        )?;
                    }
                    owner.detach(vol_a, epoch, att_a1)?;
                    owner.attach(vol_a, epoch, att_a2)?;
                    fenced.store(true, Ordering::Release);
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("scope stress worker panicked")?;
            }
            Ok(())
        })?;

        assert_eq!(checks.load(Ordering::Relaxed), 6 * 64);
        assert!(owner.checked_journal_scope(access_a1).is_err());
        assert_eq!(
            owner.checked_journal_scope(access_a2)?.1,
            8 * SECTOR_BYTES as u64
        );
        assert_eq!(
            owner.checked_journal_scope(access_b1)?.1,
            16 * SECTOR_BYTES as u64
        );
        Ok(())
    }
}
