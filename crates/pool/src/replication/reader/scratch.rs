use std::sync::Mutex;

pub(super) const MAX_SCRATCH_POOL_ENTRIES: usize = 32;

#[derive(Default)]
pub(super) struct ReaderScratch {
    pub(super) shard_bufs: Vec<Vec<u8>>,
    chunk_buf: Vec<u8>,
}

impl ReaderScratch {
    pub(super) fn ensure_shard_bufs(&mut self, count: usize, cap: usize) -> &mut [Vec<u8>] {
        while self.shard_bufs.len() < count {
            self.shard_bufs.push(Vec::with_capacity(cap));
        }
        for buf in &mut self.shard_bufs[..count] {
            buf.clear();
            buf.reserve(cap);
        }
        &mut self.shard_bufs[..count]
    }

    pub(super) fn ensure_chunk_buf(&mut self, len: usize) -> &mut [u8] {
        if self.chunk_buf.len() < len {
            self.chunk_buf.resize(len, 0);
        }
        &mut self.chunk_buf[..len]
    }

    pub(super) fn split_for_repair(
        &mut self,
        shard_count: usize,
        window_len: usize,
    ) -> (&mut [Vec<u8>], &mut [u8]) {
        self.ensure_shard_bufs(shard_count, window_len);
        self.ensure_chunk_buf(window_len);
        (
            &mut self.shard_bufs[..shard_count],
            &mut self.chunk_buf[..window_len],
        )
    }
}

/// Bounded lock-minimal pool of reusable [`ReaderScratch`] workspaces.
///
/// Only the brief `Vec::pop` / `Vec::push` (~10 ns) acquires the mutex; network
/// RPCs and erasure math execute without holding any pool lock.
pub(super) struct ScratchPool {
    entries: Mutex<Vec<ReaderScratch>>,
    max_entries: usize,
}

impl Default for ScratchPool {
    fn default() -> Self {
        Self::new(MAX_SCRATCH_POOL_ENTRIES)
    }
}

impl ScratchPool {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            max_entries,
        }
    }

    pub(super) fn acquire(&self) -> ScratchGuard<'_> {
        let scratch = self
            .entries
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop())
            .unwrap_or_default();
        ScratchGuard {
            pool: self,
            scratch,
        }
    }

    #[cfg(test)]
    pub(super) fn lock(&self) -> std::result::Result<TestScratchGuard<'_>, ()> {
        let guard = self.entries.lock().map_err(|_| ())?;
        if guard.is_empty() {
            return Err(());
        }
        Ok(TestScratchGuard(guard))
    }

    #[cfg(test)]
    pub(super) fn pooled_len(&self) -> usize {
        self.entries.lock().map(|pool| pool.len()).unwrap_or(0)
    }
}

#[cfg(test)]
pub(super) struct TestScratchGuard<'a>(std::sync::MutexGuard<'a, Vec<ReaderScratch>>);

#[cfg(test)]
impl std::ops::Deref for TestScratchGuard<'_> {
    type Target = ReaderScratch;

    fn deref(&self) -> &Self::Target {
        &self.0[self.0.len() - 1]
    }
}

pub(super) struct ScratchGuard<'a> {
    pool: &'a ScratchPool,
    scratch: ReaderScratch,
}

impl ScratchGuard<'_> {
    pub(super) fn get_mut(&mut self) -> &mut ReaderScratch {
        &mut self.scratch
    }
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        let scratch = std::mem::take(&mut self.scratch);
        if let Ok(mut pool) = self.pool.entries.lock()
            && pool.len() < self.pool.max_entries
        {
            pool.push(scratch);
        }
    }
}
