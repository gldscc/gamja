//! Geometry-only expansion shares writer admission; pinned immutable readers keep their old bounds.
use super::Transaction;
use crate::{Error, Result, Store};
use std::{path::Path, sync::atomic::Ordering, time::Duration};
impl Store {
    pub fn join_online_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.join_image(path, capacity))
    }
    pub fn join_online_blank_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        if self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .member_at(path.as_ref())?
            .is_some()
        {
            return self
                .begin_write_wait(Duration::from_secs(2))?
                .geometry(|group| group.join_blank_device(path));
        }
        let device = crate::device::Group::verify_blank_device(path.as_ref())?;
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.join_verified_device(device))
    }
    pub fn grow_online_device(&self, id: u32) -> Result<u64> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.grow_device(id))
    }
    pub fn grow_online_image(&self, id: u32, capacity: u64) -> Result<u64> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.grow_image(id, capacity))
    }
}
impl Transaction<'_> {
    fn geometry<T>(
        mut self,
        operation: impl FnOnce(&mut crate::device::Group) -> Result<T>,
    ) -> Result<T> {
        let root = self.group.root();
        let id = self.group.id();
        let result = operation(&mut self.group);
        if self.group.is_fenced() || self.group.root() != root || self.group.id() != id {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(
                "geometry expansion fenced; reopen authoritative members".into(),
            ));
        }
        if result.is_ok() {
            self.closed = true;
            return self.inner.finish_online_commit(&self.group, result);
        }
        result
    }
}
