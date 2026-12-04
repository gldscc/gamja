//! One ready follower may join a sector write while it acquires the Store writer.
use super::{
    Access, NativeBlockShard, SECTOR_BYTES, Scope, Transaction, WRITE_WAIT, checked_end,
    write_sector,
};
use bytes::Bytes;
use contracts::block::{BlockOwner, BufferedSectorWrite, shared_approval_error};
use model::{CachePadded, Error, Result};
use std::sync::{Mutex, MutexGuard, mpsc};

pub(super) struct Lane {
    cross_volume: bool,
    slot: CachePadded<Mutex<Option<Slot>>>,
}

struct Slot {
    access: Access,
    offset: u64,
    follower: Option<Follower>,
}

struct Follower {
    access: Access,
    offset: u64,
    body: Bytes,
    // Oneshot sync reply channel from the leader block writer to its coalesced follower.
    #[allow(clippy::disallowed_types)]
    done: mpsc::SyncSender<Result<()>>,
}

struct Offer<'a> {
    lane: &'a Lane,
    active: bool,
}

impl Offer<'_> {
    fn close(&mut self) -> Option<Follower> {
        if !self.active {
            return None;
        }
        self.active = false;
        self.lane.lock().ok()?.take().and_then(|slot| slot.follower)
    }
}

impl Drop for Offer<'_> {
    fn drop(&mut self) {
        self.close();
    }
}

impl Lane {
    pub(super) fn new(cross_volume: bool) -> Self {
        Self {
            cross_volume,
            slot: CachePadded::new(Mutex::new(None)),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Option<Slot>>> {
        self.slot
            .lock()
            .map_err(|_| Error::OutcomeUnknown("block pair lane lock poisoned".into()))
    }

    pub(super) fn same_volume_only(&self) -> bool {
        !self.cross_volume
    }

    pub(super) fn write(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        body: Bytes,
    ) -> Result<()> {
        let scope = owner.access_scope(access)?;
        checked_end(u64::MAX, offset, SECTOR_BYTES)?;
        let mut slot = self.lock()?;
        if let Some(first) = slot.as_mut() {
            let separate_sectors = first.access == access && first.offset != offset;
            let separate_volumes = self.cross_volume && first.access.volume != access.volume;
            if first.follower.is_none() && (separate_sectors || separate_volumes) {
                // Oneshot sync reply channel for a single coalesced block sector write.
                #[allow(clippy::disallowed_methods)]
                let (done, receive) = mpsc::sync_channel(1);
                first.follower = Some(Follower {
                    access,
                    offset,
                    body,
                    done,
                });
                drop(slot);
                return receive.recv().map_err(|_| {
                    Error::OutcomeUnknown("coalesced block writer ended without a decision".into())
                })?;
            }
            drop(slot);
            return owner.write(access, offset, &body);
        }
        *slot = Some(Slot {
            access,
            offset,
            follower: None,
        });
        drop(slot);
        let mut offer = Offer {
            lane: self,
            active: true,
        };
        let mut reply = None;
        let first = BufferedSectorWrite {
            access,
            offset,
            body,
        };
        let (first, second) = write_cow_offered(owner, Ok(scope), first, || {
            offer.close().map(|peer| {
                reply = Some(peer.done);
                BufferedSectorWrite {
                    access: peer.access,
                    offset: peer.offset,
                    body: peer.body,
                }
            })
        });
        if let (Some(reply), Some(second)) = (reply, second) {
            let _ = reply.try_send(second);
        }
        first
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> (bool, bool) {
        let slot = self.lock().expect("block pair lane lock");
        (
            slot.is_some(),
            slot.as_ref().is_some_and(|slot| slot.follower.is_some()),
        )
    }
}

pub(super) fn write_cow_offered(
    owner: &NativeBlockShard,
    scope: Result<Scope>,
    first: BufferedSectorWrite,
    take: impl FnOnce() -> Option<BufferedSectorWrite>,
) -> (Result<()>, Option<Result<()>>) {
    let started = scope.and_then(|scope| {
        owner
            .store
            .begin_write_wait(WRITE_WAIT)
            .map(|tx| (scope, tx))
    });
    let peer = take();
    let paired = peer.is_some();
    let decision = (|| {
        let (scope, mut tx) = started?;
        let cross_volume = peer
            .as_ref()
            .is_some_and(|peer| peer.access.volume != first.access.volume);
        let capacity = checked_capacity(owner, &mut tx, &scope, first.access);
        let second = peer.as_ref().map(|peer| {
            let peer_scope = if peer.access == first.access {
                if peer.offset == first.offset {
                    return Err(Error::InvalidArgument(
                        "paired Block sectors overlap".into(),
                    ));
                }
                None
            } else {
                Some(owner.access_scope(peer.access)?)
            };
            // Each volume has its own durable epoch, attachment and bound.
            let capacity = if let Some(peer_scope) = &peer_scope {
                checked_capacity(owner, &mut tx, peer_scope, peer.access)?
            } else {
                *capacity.as_ref().map_err(shared_approval_error)?
            };
            check_sector(capacity, peer)?;
            Ok(peer_scope)
        });
        let first_result = capacity.and_then(|capacity| check_sector(capacity, &first));
        if first_result.is_ok() {
            stage_sector(owner, &mut tx, &scope, &first)?;
        }
        drop(first);
        let second_result = match peer.zip(second) {
            Some((peer, Ok(peer_scope))) => {
                stage_sector(owner, &mut tx, peer_scope.as_ref().unwrap_or(&scope), &peer)?;
                Some(Ok(()))
            }
            Some((_, Err(error))) => Some(Err(error)),
            None => None,
        };
        tx.commit()?;
        if first_result.is_ok()
            && matches!(second_result, Some(Ok(())))
            && model::io::trace::joint_cow_probe_enabled()
        {
            let request = model::io::trace::current().map_or(0, |trace| trace.id());
            model::log::info(
                "block_cow_pair",
                "committed",
                &[
                    model::log::Field::u64("request", request),
                    model::log::Field::u64("cross_volume", u64::from(cross_volume)),
                ],
            );
        }
        Ok((first_result, second_result))
    })();
    match decision {
        Ok(result) => result,
        Err(error) => {
            let second = paired.then(|| Err(shared_approval_error(&error)));
            (Err(error), second)
        }
    }
}

fn check_sector(capacity: u64, write: &BufferedSectorWrite) -> Result<()> {
    if write.body.len() != SECTOR_BYTES {
        return Err(Error::InvalidArgument(
            "paired Block write must be one sector".into(),
        ));
    }
    checked_end(capacity, write.offset, SECTOR_BYTES).map(|_| ())
}

fn stage_sector(
    owner: &NativeBlockShard,
    tx: &mut Transaction<'_>,
    scope: &Scope,
    write: &BufferedSectorWrite,
) -> Result<()> {
    owner.record_access(write.access, write.offset, SECTOR_BYTES);
    write_sector(
        tx,
        &scope.sector(write.offset / SECTOR_BYTES as u64),
        &write.body,
    )
}

fn checked_capacity(
    owner: &NativeBlockShard,
    tx: &mut Transaction<'_>,
    scope: &Scope,
    access: Access,
) -> Result<u64> {
    let state = owner.load_state(tx.get(scope.key())?)?;
    state.check_access(access)?;
    Ok(state.bytes)
}
