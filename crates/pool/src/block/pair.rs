//! One ready follower may join a sector write while it acquires the Store writer.
use super::{Access, NativeBlockShard, SECTOR_BYTES, WRITE_WAIT, checked_end, write_sector};
use bytes::Bytes;
use contracts::block::{BlockOwner, shared_approval_error};
use model::{Error, Result};
use std::{
    sync::{Condvar, Mutex, MutexGuard, mpsc},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Lane {
    slot: Mutex<Option<Slot>>,
    ready: Condvar,
}

struct Slot {
    access: Access,
    offset: u64,
    follower: Option<Follower>,
}

pub(super) struct Follower {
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
            if first.access == access && first.offset != offset && first.follower.is_none() {
                let (done, receive) = mpsc::channel();
                first.follower = Some(Follower { offset, body, done });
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
        let mut tx = owner.store.begin_write_wait(WRITE_WAIT)?;
        let follower = offer.close();
        let state = owner.load_state(tx.get(scope.key())?)?;
        if let Err(error) = state.check_access(access) {
            if let Some(Follower { body, done, .. }) = follower {
                drop(body);
                let _ = done.send(state.check_access(access));
            }
            return Err(error);
        }
        let first = checked_end(state.bytes, offset, SECTOR_BYTES).map(|_| ());
        if first.is_ok() {
            owner.record_access(access, offset, SECTOR_BYTES);
            write_sector(&mut tx, &scope.sector(offset / SECTOR_BYTES as u64), &body)?;
        }
        drop(body);
        if let Some(Follower { offset, body, done }) = follower {
            let second = checked_end(state.bytes, offset, SECTOR_BYTES).map(|_| ());
            if second.is_ok() {
                owner.record_access(access, offset, SECTOR_BYTES);
                write_sector(&mut tx, &scope.sector(offset / SECTOR_BYTES as u64), &body)?;
            }
            drop(body);
            tx.commit()?;
            let _ = done.send(second);
        } else {
            tx.commit()?;
        }
        first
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
