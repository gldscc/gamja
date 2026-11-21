//! The bounded completed replay store and its separate new-execution domain.
use super::super::Replay;
use std::{
    collections::VecDeque,
    io,
    net::IpAddr,
    sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

pub(in crate::server) struct Cache {
    completed: Mutex<VecDeque<Replay>>,
    execution: RwLock<()>,
    max_bytes: usize,
}

pub(in crate::server) struct Execution<'a, Guard> {
    cache: &'a Cache,
    _guard: Guard,
}

impl Cache {
    pub fn new(completed: VecDeque<Replay>, max_bytes: usize) -> Self {
        Self {
            completed: Mutex::new(completed),
            execution: RwLock::new(()),
            max_bytes,
        }
    }

    pub fn lookup(&self, peer: IpAddr, digest: [u8; 32]) -> io::Result<Option<Vec<u8>>> {
        Ok(self
            .completed()?
            .iter()
            .find(|r| r.peer == peer && r.digest == digest)
            .map(|r| r.response.clone()))
    }

    pub fn contains(&self, peer: IpAddr, digests: &[[u8; 32]]) -> io::Result<bool> {
        Ok(self
            .completed()?
            .iter()
            .any(|r| r.peer == peer && digests.contains(&r.digest)))
    }

    pub fn exclusive(&self) -> io::Result<Execution<'_, RwLockWriteGuard<'_, ()>>> {
        Ok(Execution {
            cache: self,
            _guard: self.execution.write().map_err(|_| unavailable())?,
        })
    }

    /// The caller must protect its authenticated inode and replay identity against
    /// other shared executions before checking a miss and through remembering the reply.
    pub fn shared(&self) -> io::Result<Execution<'_, RwLockReadGuard<'_, ()>>> {
        Ok(Execution {
            cache: self,
            _guard: self.execution.read().map_err(|_| unavailable())?,
        })
    }

    pub fn snapshot<T>(
        &self,
        read: impl FnOnce(&VecDeque<Replay>) -> io::Result<T>,
    ) -> io::Result<T> {
        let current = self.completed()?;
        read(&current)
    }

    fn completed(&self) -> io::Result<MutexGuard<'_, VecDeque<Replay>>> {
        let completed = self.completed.lock().map_err(|_| unavailable())?;
        if self.execution.is_poisoned() {
            return Err(unavailable());
        }
        Ok(completed)
    }

    #[cfg(test)]
    pub fn execution_idle(&self) -> bool {
        self.execution.try_write().is_ok()
    }
}

impl<Guard> Execution<'_, Guard> {
    pub fn lookup(&self, peer: IpAddr, digest: [u8; 32]) -> io::Result<Option<Vec<u8>>> {
        self.cache.lookup(peer, digest)
    }

    pub fn contains(&self, peer: IpAddr, digests: &[[u8; 32]]) -> io::Result<bool> {
        self.cache.contains(peer, digests)
    }

    pub fn remember<'a>(
        &self,
        peer: IpAddr,
        replies: impl IntoIterator<Item = ([u8; 32], &'a [u8])>,
    ) -> io::Result<()> {
        let mut completed = self.cache.completed()?;
        for (digest, response) in replies {
            while !completed.is_empty()
                && (completed.len() >= 128
                    || completed.iter().map(|r| r.response.len()).sum::<usize>() + response.len()
                        > self.cache.max_bytes)
            {
                completed.pop_front();
            }
            if response.len() <= self.cache.max_bytes {
                completed.push_back(Replay {
                    peer,
                    digest,
                    response: response.to_vec(),
                });
            }
        }
        Ok(())
    }
}

fn unavailable() -> io::Error {
    io::Error::other("NFS replay cache poisoned")
}
