//! Two bounded chunk loans share one read reservation and snapshot until the final frame clone.
use super::*;
use bytes::Bytes;
use std::sync::{Arc, Condvar, Mutex};

const LOANS: usize = 2;
const MAX: usize = ::blob::chunking::MAX_BYTES;
const _: () = assert!((LOANS + 1) * MAX < READ_BYTES);
struct Buffers {
    free: Vec<Vec<u8>>,
    available: usize,
    closed: bool,
}
pub(super) struct Scope {
    buffers: Mutex<Buffers>,
    available: Condvar,
    _memory: MemoryLease,
    snapshot: Snapshot,
    counters: Arc<FrameCounters>,
}
impl Scope {
    pub fn new(memory: MemoryLease, snapshot: Snapshot, counters: Arc<FrameCounters>) -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::new(Buffers {
                free: Vec::with_capacity(LOANS),
                available: LOANS,
                closed: false,
            }),
            available: Condvar::new(),
            _memory: memory,
            snapshot,
            counters,
        })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    pub fn acquire(self: &Arc<Self>) -> Loan {
        let mut state = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        while state.available == 0 {
            state = self
                .available
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
        state.available -= 1;
        let live = self.counters.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.counters.peak.fetch_max(live, Ordering::Relaxed);
        Loan {
            bytes: Some(state.free.pop().unwrap_or_default()),
            scope: self.clone(),
        }
    }
    fn close(&self) {
        let mut state = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.free.clear();
    }
}
pub(super) struct Producer(pub Arc<Scope>);
impl Drop for Producer {
    fn drop(&mut self) {
        self.0.close();
    }
}
pub(super) struct Loan {
    bytes: Option<Vec<u8>>,
    scope: Arc<Scope>,
}
impl AsRef<[u8]> for Loan {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_deref().unwrap()
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        let mut state = self.scope.buffers.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = self.bytes.take().unwrap_or_default();
        if !state.closed {
            state.free.push(bytes);
        } else {
            drop(bytes);
        }
        self.scope.counters.live.fetch_sub(1, Ordering::Relaxed);
        state.available += 1;
        self.scope.available.notify_one();
    }
}
#[derive(Default)]
pub(super) struct Reader {
    encoded: Vec<u8>,
    decoder: compression::Decoder,
}
fn resize(bytes: &mut Vec<u8>, length: usize) -> Result<()> {
    if length > bytes.capacity() {
        let capacity = length.next_power_of_two().min(MAX);
        bytes
            .try_reserve_exact(capacity - bytes.len())
            .map_err(|_| Error::ResourceExhausted("owned chunk buffer allocation failed".into()))?;
    }
    if bytes.capacity() > MAX {
        return Err(format::corrupt("owned chunk allocation exceeds bound"));
    }
    bytes.resize(length, 0);
    Ok(())
}
impl Reader {
    pub fn read(
        &mut self,
        snapshot: &Snapshot,
        location: Locator,
        mut loan: Loan,
    ) -> Result<Bytes> {
        let stored = location.stored_bytes as usize;
        let logical = location.logical_bytes as usize;
        if stored == 0 || stored > MAX || logical == 0 || logical > MAX {
            return Err(format::corrupt("native chunk exceeds bounded length"));
        }
        if location.codec == compression::RAW {
            let bytes = loan.bytes.as_mut().unwrap();
            resize(bytes, stored)?;
            snapshot.read_bytes(location.address, bytes)?;
            let raw = self.decoder.decode(location.codec, bytes, logical)?;
            if ChunkId::from_bytes(raw) != location.hash {
                return Err(format::corrupt("native chunk digest mismatch"));
            }
        } else {
            resize(&mut self.encoded, stored)?;
            snapshot.read_bytes(location.address, &mut self.encoded)?;
            self.decoder.replace_output(loan.bytes.take().unwrap())?;
            let checked = self
                .decoder
                .decode(location.codec, &self.encoded, logical)
                .and_then(|raw| {
                    if ChunkId::from_bytes(raw) == location.hash {
                        Ok(())
                    } else {
                        Err(format::corrupt("native chunk digest mismatch"))
                    }
                });
            loan.bytes = Some(self.decoder.take_output());
            checked?;
            if loan.bytes.as_ref().unwrap().capacity() > MAX {
                return Err(format::corrupt("decoded allocation exceeds bounded chunk"));
            }
        }
        Ok(Bytes::from_owner(loan))
    }
}
