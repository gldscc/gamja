#![forbid(unsafe_code)]
//! Bounded synchronous producers with asynchronous or synchronous consumers.
//! Payload buffers are recycled only after the last Bytes clone/slice is dropped.
mod frame;
#[cfg(feature = "http")]
pub mod http;
pub mod net;
mod pool;
mod reader;
mod writer;
pub use frame::{FrameWriter, ProducerCompletion};

use model::{Error, Result};
pub use reader::{Reader, Receiver};
use std::sync::Arc;
pub use writer::Writer;

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

#[derive(Clone, Copy)]
pub struct Config {
    pub buffer_bytes: usize,
    pub buffer_count: usize,
}
impl Config {
    pub fn validate(self) -> Result<()> {
        if !(4096..=262144).contains(&self.buffer_bytes) || !(1..=8).contains(&self.buffer_count) {
            return Err(Error::InvalidArgument(
                "invalid stream buffer limits".into(),
            ));
        }
        Ok(())
    }
    /// Payload capacity plus a conservative fixed bookkeeping allowance.
    /// This is requested admission, not a claim about allocator RSS overhead.
    pub fn reservation_bytes_for(self, length: u64) -> Result<usize> {
        self.validate()?;
        let config = self.for_length(length);
        Ok(if length == 0 {
            0
        } else {
            config.buffer_count * (config.buffer_bytes + 256) + 4096
        })
    }
    fn for_length(self, length: u64) -> Self {
        let buffer_bytes = length.min(self.buffer_bytes as u64) as usize;
        let buffer_count = if buffer_bytes == 0 {
            0
        } else {
            length
                .div_ceil(buffer_bytes as u64)
                .min(self.buffer_count as u64) as usize
        };
        Self {
            buffer_bytes,
            buffer_count,
        }
    }
}

pub fn channel(
    config: Config,
    expected_bytes: u64,
    reserve: Option<&Arc<MemoryReserve>>,
) -> Result<(Writer, Receiver)> {
    let charge = config.reservation_bytes_for(expected_bytes)?;
    let config = config.for_length(expected_bytes);
    let reservation = if charge == 0 {
        None
    } else {
        reserve.map(|reserve| reserve(charge)).transpose()?
    };
    let pool = pool::Pool::new(config, reservation)?;
    let (sender, receiver) = tokio::sync::mpsc::channel(config.buffer_count.max(1));
    Ok((
        Writer::new(sender, pool.clone(), expected_bytes),
        Receiver::new(receiver, pool, expected_bytes),
    ))
}

#[cfg(test)]
mod tests;

/// Sink credits only: native source owners account their actual allocations separately.
pub fn frame_channel(
    config: Config,
    expected_bytes: u64,
    reserve: Option<&Arc<MemoryReserve>>,
) -> Result<(FrameWriter, Receiver)> {
    config.validate()?;
    let config = config.for_length(expected_bytes);
    let charge = if expected_bytes == 0 {
        0
    } else {
        config.buffer_count * 256 + 4096
    };
    let reservation = if charge == 0 {
        None
    } else {
        reserve.map(|reserve| reserve(charge)).transpose()?
    };
    let pool = pool::Pool::credits(config, reservation)?;
    let (sender, receiver) = tokio::sync::mpsc::channel(config.buffer_count.max(1));
    Ok((
        FrameWriter::new(sender, pool.clone(), expected_bytes, reserve.cloned()),
        Receiver::new(receiver, pool, expected_bytes),
    ))
}
