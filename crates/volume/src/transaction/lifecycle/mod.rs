use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use super::{Kind, Permit, Store, fenced, lock_error, reserve_working};
use crate::{Error, Result};

impl Store {
    /// Trusted typed collector only. Admission remains closed; all existing views must be gone.
    pub fn collect_segments(
        &self,
        visit: impl FnOnce(
            &super::Snapshot,
            &mut dyn FnMut(crate::Address, usize) -> Result<()>,
        ) -> Result<()>,
    ) -> Result<crate::device::CollectionStats> {
        let mut admission = self.inner.admission.lock().map_err(|_| lock_error())?;
        if !admission.draining || !admission.is_idle() {
            return Err(Error::ResourceExhausted(
                "collection requires fully drained Store".into(),
            ));
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        admission.writers = 1;
        drop(admission);
        let _permit = Permit::new(self.inner.clone(), Kind::Writer);
        let _working = reserve_working(&self.inner)?;
        self.inner.cache.clear();
        let mut group = self.inner.group.lock().map_err(|_| lock_error())?;
        self.inner.retire_published_reader()?;
        let result = catch_unwind(AssertUnwindSafe(|| {
            group.collect_segments(|reader, mark| {
                let source = super::Snapshot::from_reader(self.inner.clone(), reader.clone())?;
                visit(&source, mark)
            })
        }));
        self.inner.cache.clear();
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
        }
        match result {
            Ok(result) => {
                if let Ok(stats) = &result {
                    self.inner
                        .pending_free
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .clear();
                    self.inner.pending_free_count.store(0, Ordering::Release);
                    self.inner
                        .last_pending_free_segments
                        .store(stats.free_segments, Ordering::Relaxed);
                }
                result
            }
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        }
    }
    /// A bounded typed mark on an idle Store. A concurrent terminal drain is never reopened.
    /// A generation is swept at most once until an ordinary commit changes it again.
    pub fn try_collect_segments(
        &self,
        mark_time: Duration,
        visit: impl FnOnce(
            &super::Snapshot,
            &mut dyn FnMut(crate::Address, usize) -> Result<()>,
            &dyn Fn() -> Result<()>,
        ) -> Result<()>,
    ) -> Result<Option<crate::device::CollectionStats>> {
        let mut admission = self.inner.admission.lock().map_err(|_| lock_error())?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() || !admission.is_idle() {
            return Ok(None);
        }
        let last = admission.last_capacity_sweep;
        admission.collecting = true;
        admission.writers = 1;
        drop(admission);

        let _permit = Permit::new(self.inner.clone(), Kind::Collection);
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.group.lock().map_err(|_| lock_error())?;
        let generation = group.generation();
        if last == Some(generation) {
            return Ok(None);
        }
        let deadline = Instant::now()
            .checked_add(mark_time)
            .ok_or(Error::InvalidArgument("mark deadline overflow"))?;
        let expired = std::cell::Cell::new(false);
        let check = || {
            if Instant::now() >= deadline {
                expired.set(true);
                Err(Error::ResourceExhausted(
                    "capacity collection mark timed out".into(),
                ))
            } else {
                Ok(())
            }
        };

        self.inner.retire_published_reader()?;
        self.inner.cache.clear();
        let attempt = catch_unwind(AssertUnwindSafe(|| {
            group.collect_segments_checked(
                |reader, mark| {
                    let source = super::Snapshot::from_reader(self.inner.clone(), reader.clone())?;
                    visit(&source, mark, &check)
                },
                &check,
            )
        }));
        let (result, remember) = match attempt {
            Ok(Ok(stats)) => {
                self.inner
                    .pending_free
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clear();
                self.inner.pending_free_count.store(0, Ordering::Release);
                self.inner
                    .last_pending_free_segments
                    .store(stats.free_segments, Ordering::Relaxed);
                self.inner.finish_online_commit(&group, Ok(()))?;
                (Ok(Some(stats)), Some(stats.generation))
            }
            Ok(Err(error @ Error::ResourceExhausted(_)))
                if !group.is_fenced() && group.generation() == generation =>
            {
                // Scratch writes never selected a new free bank. The original view is valid.
                self.inner.finish_online_commit(&group, Ok(()))?;
                (Err(error), expired.get().then_some(generation))
            }
            Ok(Err(error)) => {
                self.inner.fenced.store(true, Ordering::Release);
                (Err(error), None)
            }
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        };
        if let Some(generation) = remember {
            drop(group);
            self.inner
                .admission
                .lock()
                .map_err(|_| lock_error())?
                .last_capacity_sweep = Some(generation);
        }
        result
    }

    /// Trusted geometry maintenance only, after a successful drain. Never reclaims/reuses pages.
    /// The owner ID and application root must remain unchanged; admission stays closed afterward.
    pub fn drained_maintenance<T>(
        &self,
        operation: impl FnOnce(&mut crate::device::Group) -> Result<T>,
    ) -> Result<T> {
        let mut admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !admission.draining || !admission.is_idle() {
            return Err(Error::ResourceExhausted(
                "device maintenance requires a fully drained Store".to_owned(),
            ));
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        admission.writers = 1;
        drop(admission);
        let _permit = Permit::new(self.inner.clone(), Kind::Writer);
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.group.lock().map_err(|_| lock_error())?;
        self.inner.retire_published_reader()?;
        let root = group.root();
        let id = group.id();
        let before = group.stats();
        let before_allocation: Vec<_> = before
            .devices
            .iter()
            .map(|d| (d.id, group.allocation_signature(d.id, true)))
            .collect();
        let outcome = catch_unwind(AssertUnwindSafe(|| operation(&mut group)));
        let result = match outcome {
            Ok(result) => result,
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        };
        if group.is_fenced() || group.id() != id || group.root() != root {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        let after = group.stats();
        let allocator_changed = before_allocation
            .iter()
            .any(|(id, signature)| *signature != group.allocation_signature(*id, true));
        let payload_changed = allocator_changed
            || before.devices.iter().any(|old| {
                after
                    .devices
                    .iter()
                    .find(|new| new.id == old.id)
                    .is_none_or(|new| {
                        new.uuid != old.uuid
                            || new.committed_tail != old.committed_tail
                            || new.capacity < old.capacity
                    })
            })
            || after.devices.iter().any(|new| {
                !before.devices.iter().any(|old| old.id == new.id)
                    && new.committed_tail != crate::format::DATA_START
            });
        if payload_changed {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(
                "geometry maintenance changed acknowledged payload identity/bounds".to_owned(),
            ));
        }
        let discarded = group.stats().devices.iter().any(|device| {
            group.allocation_signature(device.id, false)
                != group.allocation_signature(device.id, true)
        });
        if group.rollback_uncommitted().is_err() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        self.inner.cache.clear();
        if discarded && result.is_ok() {
            return Err(Error::Conflict(
                "geometry maintenance cannot acknowledge uncommitted payloads".to_owned(),
            ));
        }
        result
    }

    pub fn join_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.drained_maintenance(|group| group.join_image(path, capacity))
    }
    pub fn join_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        self.drained_maintenance(|group| group.join_device(path))
    }
    pub fn grow_image(&self, id: u32, capacity: u64) -> Result<u64> {
        self.drained_maintenance(|group| group.grow_image(id, capacity))
    }
    pub fn grow_device(&self, id: u32) -> Result<u64> {
        self.drained_maintenance(|group| group.grow_device(id))
    }
    /// Publish/flush the same root. This never reclaims pages or authorizes device changes.
    pub fn checkpoint(&self) -> Result<u64> {
        let _permit = self.admit(Kind::Writer)?;
        let mut group = self.inner.group.lock().map_err(|_| lock_error())?;
        let root = group.root();
        let result = group.commit(root);
        self.inner.finish_online_commit(&group, result)
    }

    /// Permanently stop new admission; a timeout leaves the Store draining for a later retry.
    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("drain timeout overflow"))?;
        let mut admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        admission.draining = true;
        self.inner.changed.notify_all();
        if let Some(node) = self.inner.node_journal_admission.get() {
            // Node waiters check their own owner's state while holding the node queue lock.
            drop(admission);
            node.notify_waiters();
            admission = self
                .inner
                .admission
                .lock()
                .unwrap_or_else(|error| error.into_inner());
        }
        while !admission.is_idle() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "drain timed out waiting for Store activity; admission remains closed"
                        .to_owned(),
                ));
            }
            let waited = self
                .inner
                .changed
                .wait_timeout(admission, remaining)
                .map_err(|_| lock_error())?;
            admission = waited.0;
        }
        drop(admission);
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut group = self.inner.group.lock().map_err(|_| lock_error())?;
        self.inner.retire_published_reader()?;
        let root = group.root();
        match group.commit(root) {
            Ok(generation) => Ok(generation),
            Err(error) => {
                self.inner.fenced.store(true, Ordering::Release);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits,
        device::{FaultAction, FaultInjection, Group},
    };

    #[test]
    fn capacity_sweep_deduplicates_handles_timeout_and_fences_on_io_error() -> Result<()> {
        // 1. Local sweep deduplicates at published generation, blocks sibling admission, and respects concurrent drain.
        {
            let directory = tempfile::tempdir()?;
            let store = Store::new(
                Group::create_image(directory.path().join("source.img"), 32 << 20)?,
                Limits::default(),
            )?;
            let other = Store::new(
                Group::create_image(directory.path().join("other.img"), 32 << 20)?,
                Limits::default(),
            )?;
            store.transaction(|tx| tx.put(b"key", b"acknowledged"))?;
            let view = store.snapshot()?;
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| unreachable!())?
                    .is_none()
            );
            drop(view);

            let sweep = store
                .try_collect_segments(Duration::from_secs(2), |_, _, _| {
                    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
                    other.transaction(|tx| tx.put(b"other", b"uninterrupted"))
                })?
                .unwrap();
            assert_eq!(store.generation()?, sweep.generation);
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| unreachable!())?
                    .is_none()
            );
            store.transaction(|tx| tx.put(b"new", b"value"))?;
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| {
                        assert!(matches!(
                            store.drain(Duration::ZERO),
                            Err(Error::ResourceExhausted(_))
                        ));
                        Ok(())
                    })?
                    .is_some()
            );
            assert!(store.is_draining());
            assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
        }

        // 2. Sweep timeout republishes cleanly, while scratch I/O failure fences and preserves prior commits.
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("fault.img");
        let store = Store::new(Group::create_image(&path, 32 << 20)?, Limits::default())?;
        store.transaction(|tx| tx.put(b"key", b"acknowledged"))?;
        let generation = store.generation()?;
        assert!(matches!(
            store.try_collect_segments(Duration::ZERO, |_, _, _| unreachable!()),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(store.generation()?, generation);
        assert_eq!(store.get(b"key")?.unwrap().as_ref(), b"acknowledged");

        store.transaction(|tx| tx.put(b"new", b"value"))?;
        let mut writer = store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(matches!(
            store.try_collect_segments(Duration::from_secs(2), |_, _, _| unreachable!()),
            Err(Error::Io(_))
        ));
        assert!(store.is_fenced());
        drop(store);
        let reopened = Store::new(Group::open(&[path])?, Limits::default())?;
        assert_eq!(reopened.get(b"key")?.unwrap().as_ref(), b"acknowledged");
        assert_eq!(reopened.get(b"new")?.unwrap().as_ref(), b"value");
        Ok(())
    }
}
