use crate::Config;
use bytes::Bytes;
use model::{Error, Result};
use std::{
    io,
    sync::{Arc, Condvar, Mutex},
};

pub(crate) struct Pool {
    state: Mutex<State>,
    available: Condvar,
    buffer_bytes: usize,
    count: usize,
    // The lease must be Sync behind this mutex, although its owner need only be Send.
    _reservation: Mutex<Option<Box<dyn Send>>>,
}
struct State {
    free: Vec<Option<Vec<u8>>>,
    closed: bool,
    outstanding: usize,
    producer_done: bool,
    lifetime: Option<Box<dyn Send>>,
}
pub(crate) struct Buffer {
    pub(crate) data: Option<Vec<u8>>,
    length: usize,
    pub(crate) pool: Arc<Pool>,
}
impl Pool {
    pub fn new(config: Config, reservation: Option<Box<dyn Send>>) -> Result<Arc<Self>> {
        Self::with_slots(config, reservation, true)
    }
    pub fn credits(config: Config, reservation: Option<Box<dyn Send>>) -> Result<Arc<Self>> {
        Self::with_slots(config, reservation, false)
    }
    fn with_slots(
        config: Config,
        reservation: Option<Box<dyn Send>>,
        payload: bool,
    ) -> Result<Arc<Self>> {
        let mut free = Vec::with_capacity(config.buffer_count);
        for _ in 0..config.buffer_count {
            if !payload {
                free.push(None);
                continue;
            }
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(config.buffer_bytes)
                .map_err(|_| Error::ResourceExhausted("stream buffer allocation failed".into()))?;
            bytes.resize(config.buffer_bytes, 0);
            free.push(Some(bytes));
        }
        Ok(Arc::new(Self {
            state: Mutex::new(State {
                free,
                closed: false,
                outstanding: 0,
                producer_done: false,
                lifetime: None,
            }),
            available: Condvar::new(),
            buffer_bytes: config.buffer_bytes,
            count: config.buffer_count,
            _reservation: Mutex::new(reservation),
        }))
    }
    pub fn retain(&self, lease: Box<dyn Send>) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.lifetime.is_some() || state.producer_done {
            return Err(Error::InvalidArgument(
                "stream lifetime already attached or finished",
            ));
        }
        state.lifetime = Some(lease);
        Ok(())
    }
    pub fn producer_done(&self) {
        let lease = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.producer_done = true;
            state.completed_lifetime()
        };
        // Semaphore wakeups/destructors never run while holding the credit-pool mutex.
        drop(lease);
    }
    pub fn size(&self) -> usize {
        self.buffer_bytes
    }
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn acquire(self: &Arc<Self>) -> io::Result<Buffer> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        loop {
            if state.closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream consumer closed",
                ));
            }
            if let Some(data) = state.free.pop() {
                state.outstanding += 1;
                return Ok(Buffer {
                    data,
                    length: 0,
                    pool: self.clone(),
                });
            }
            state = self
                .available
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        }
    }
    pub fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.free.clear();
        self.available.notify_all();
    }
}
impl Buffer {
    pub fn copy(mut self, input: &[u8]) -> Result<Bytes> {
        let data = self.data.as_mut().ok_or(Error::InvalidArgument(
            "stream credit buffer has no payload",
        ))?;
        if input.len() > data.len() {
            return Err(Error::InvalidArgument(
                "stream payload exceeds buffer capacity",
            ));
        }
        data[..input.len()].copy_from_slice(input);
        Ok(self.seal(input.len()))
    }
    pub fn fill(
        mut self,
        length: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Bytes> {
        let data = self.data.as_mut().ok_or(Error::InvalidArgument(
            "stream credit buffer has no payload",
        ))?;
        let slice = data.get_mut(..length).ok_or(Error::InvalidArgument(
            "stream payload exceeds buffer capacity",
        ))?;
        fill(slice)?;
        Ok(self.seal(length))
    }
    fn seal(mut self, length: usize) -> Bytes {
        self.length = length;
        Bytes::from_owner(self)
    }
}
impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        self.data
            .as_deref()
            .map_or(&[][..], |data| &data[..self.length.min(data.len())])
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        let lease = {
            let mut state = self
                .pool
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let data = self.data.take();
            if !state.closed {
                state.free.push(data);
                self.pool.available.notify_one();
            } else {
                drop(data);
            }
            state.outstanding -= 1;
            state.completed_lifetime()
        };
        drop(lease);
    }
}
impl State {
    fn completed_lifetime(&mut self) -> Option<Box<dyn Send>> {
        if self.producer_done && self.outstanding == 0 {
            self.lifetime.take()
        } else {
            None
        }
    }
}
