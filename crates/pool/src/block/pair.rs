//! One ready follower may join a sector write while it acquires the Store writer.
use super::{
    Access, NativeBlockShard, SECTOR_BYTES, Scope, Transaction, WRITE_WAIT, checked_end,
    write_sector,
};
use bytes::Bytes;
use contracts::block::{BlockOwner, shared_approval_error};
use model::{Error, Result};
use std::{
    sync::{Condvar, Mutex, MutexGuard, mpsc},
    time::Duration,
};

pub(super) struct Lane {
    cross_volume: bool,
    slot: Mutex<Option<Slot>>,
    ready: Condvar,
}

struct Slot {
    access: Access,
    offset: u64,
    follower: Option<Follower>,
}

pub(super) struct Follower {
    access: Access,
    pub(super) offset: u64,
    pub(super) body: Bytes,
    pub(super) done: mpsc::Sender<Result<()>>,
}

impl Follower {
    pub(super) fn reply_shared(self, decision: &Result<()>) {
        let reply = decision.as_ref().copied().map_err(shared_approval_error);
        drop(self.body);
        let _ = self.done.send(reply);
    }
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
        self.lane.lock().take().and_then(|slot| slot.follower)
    }

    fn close_after(&mut self, window: Duration) -> Option<Follower> {
        let (mut slot, _) = self
            .lane
            .ready
            .wait_timeout_while(self.lane.lock(), window, |slot| {
                slot.as_ref().is_some_and(|offer| offer.follower.is_none())
            })
            .unwrap_or_else(|err| err.into_inner());
        self.active = false;
        slot.take().and_then(|slot| slot.follower)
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
            slot: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Slot>> {
        self.slot.lock().unwrap_or_else(|err| err.into_inner())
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
        let mut slot = self.lock();
        if let Some(first) = slot.as_mut() {
            let separate_sectors = first.access == access && first.offset != offset;
            let separate_volumes = self.cross_volume && first.access.volume != access.volume;
            if first.follower.is_none() && (separate_sectors || separate_volumes) {
                let (done, receive) = mpsc::channel();
                first.follower = Some(Follower {
                    access,
                    offset,
                    body,
                    done,
                });
                drop(slot);
                self.ready.notify_one();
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
        if let Some(journal) = &owner.journal {
            return journal.write_offered(owner, access, offset, &body, || {
                offer.close_after(Duration::from_micros(50))
            });
        }
        let started = owner.store.begin_write_wait(WRITE_WAIT);
        let follower = offer.close();
        let decision = (|| {
            let mut tx = started?;
            let checked = checked_capacity(owner, &mut tx, &scope, access);

            // A different CSI volume has its own durable epoch, attachment and bound.
            let second = follower.as_ref().map(|peer| {
                let peer_scope = owner.access_scope(peer.access)?;
                let capacity = if peer.access == access {
                    *checked.as_ref().map_err(shared_approval_error)?
                } else {
                    checked_capacity(owner, &mut tx, &peer_scope, peer.access)?
                };
                checked_end(capacity, peer.offset, SECTOR_BYTES)?;
                Ok(peer_scope)
            });
            let first = checked
                .and_then(|capacity| checked_end(capacity, offset, SECTOR_BYTES).map(|_| ()));
            if first.is_ok() {
                owner.record_access(access, offset, SECTOR_BYTES);
                write_sector(&mut tx, &scope.sector(offset / SECTOR_BYTES as u64), &body)?;
            }
            drop(body);
            if let (Some(peer), Some(Ok(peer_scope))) = (follower.as_ref(), second.as_ref()) {
                owner.record_access(peer.access, peer.offset, SECTOR_BYTES);
                write_sector(
                    &mut tx,
                    &peer_scope.sector(peer.offset / SECTOR_BYTES as u64),
                    &peer.body,
                )?;
            }
            tx.commit()?;
            Ok((first, second))
        })();
        match decision {
            Ok((first, second)) => {
                if let Some(Follower {
                    access: peer,
                    body,
                    done,
                    ..
                }) = follower
                {
                    drop(body);
                    let second = second.expect("follower was checked").map(|_| ());
                    if first.is_ok()
                        && second.is_ok()
                        && model::io::trace::joint_cow_probe_enabled()
                    {
                        let request = model::io::trace::current().map_or(0, |trace| trace.id());
                        eprintln!(
                            "block_cow_pair request={request} cross_volume={}",
                            u8::from(access.volume != peer.volume)
                        );
                    }
                    let _ = done.send(second);
                }
                first
            }
            Err(error) => {
                let result = Err(error);
                if let Some(peer) = follower {
                    peer.reply_shared(&result);
                }
                result
            }
        }
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> (bool, bool) {
        let slot = self.lock();
        (
            slot.is_some(),
            slot.as_ref().is_some_and(|slot| slot.follower.is_some()),
        )
    }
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
