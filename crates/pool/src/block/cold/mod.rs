//! Immutable compressed frames in the existing COW tree. A sector's own key
//! is the only authoritative selector: raw bytes, a frame reference, or a hole.
mod heat;
mod sweep;

use sweep::Sweep;
pub use sweep::{ColdConfig, ColdStats};

use super::{SECTOR_BYTES, Scope};
use crate::blob::compression::{Decoder, ZSTD};
use arc_swap::ArcSwap;
use model::{CachePadded, Error, Result};
use std::sync::Arc;
use volume::{Snapshot, Value, budget::MemoryLease};

pub(super) struct Runtime {
    heat: heat::Heat,
    stats: CachePadded<ArcSwap<ColdStats>>,
    sweep: CachePadded<parking_lot::Mutex<Sweep>>,
}

impl Runtime {
    pub(super) fn new(owner: &super::NativeBlockShard, config: ColdConfig) -> Result<Self> {
        let sweep = Sweep::new(owner, config)?;
        let initial_stats = sweep.stats;
        Ok(Self {
            heat: heat::Heat::new(&owner.store, config.idle_seconds(), config.is_adaptive())?,
            stats: CachePadded::new(ArcSwap::from_pointee(initial_stats)),
            sweep: CachePadded::new(parking_lot::Mutex::new(sweep)),
        })
    }

    pub(super) fn access(&self, volume: contracts::block::VolumeId, offset: u64, bytes: usize) {
        self.heat.access(volume, offset, bytes);
    }

    pub(super) fn read_access(
        &self,
        volume: contracts::block::VolumeId,
        offset: u64,
        bytes: usize,
    ) {
        self.heat.access(volume, offset, bytes);
        self.heat.read(volume, offset, bytes);
    }

    pub(super) fn step(&self, owner: &super::NativeBlockShard) -> Result<()> {
        let mut sweep = self
            .sweep
            .try_lock()
            .ok_or_else(|| Error::ResourceExhausted("Cold Block sweep is busy".into()))?;
        let before = sweep.stats;
        let result = sweep.step(owner, &self.heat);
        if sweep.stats != before {
            self.stats.store(Arc::new(sweep.stats));
        }
        result
    }

    pub(super) fn stats(&self) -> Option<ColdStats> {
        Some(**self.stats.load())
    }
}

pub(super) const SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

pub(super) const FRAME_FLAG: u64 = 1 << 63;
const HEADER: &[u8; 4] = b"BCF1";
const HEADER_BYTES: usize = 8;
const DECODER_SCRATCH: usize = 2 * 1024 * 1024;

pub(super) fn frame_bytes(value: &[u8]) -> Result<usize> {
    if !value.starts_with(HEADER) || value.len() <= HEADER_BYTES {
        return Err(corrupt());
    }
    let bytes = model::binary::read_u32_be(&value[4..8])? as usize;
    if !supported_size(bytes) || value.len() >= bytes {
        return Err(corrupt());
    }
    Ok(bytes)
}

fn supported_size(bytes: usize) -> bool {
    matches!(bytes, 4096 | 16384 | 65536)
}

pub(super) fn encode_frame(bytes: usize, encoded: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(HEADER_BYTES + encoded.len());
    value.extend_from_slice(HEADER);
    value.extend_from_slice(&(bytes as u32).to_be_bytes());
    value.extend_from_slice(encoded);
    value
}

/// One decoder and one decoded frame per read or migration stream. Hot reads
/// never allocate a decoder and never look up a frame key.
#[derive(Default)]
pub(super) struct ReadFrames {
    cached: Option<Decoded>,
}

struct Decoded {
    start: u64,
    decoder: Decoder,
    bytes: Vec<u8>,
    _memory: MemoryLease,
}

impl ReadFrames {
    pub(super) fn sector(
        &mut self,
        view: &Snapshot,
        scope: &Scope,
        index: u64,
        limit: u64,
        value: &[u8],
        output: &mut [u8],
    ) -> Result<()> {
        if value.len() == SECTOR_BYTES {
            output.copy_from_slice(value);
            return Ok(());
        }
        if let Some(reference) = super::approval::ApprovedSector::decode(value)? {
            return reference.read(view, output);
        }
        let start = u64::from_be_bytes(value.try_into().map_err(|_| corrupt())?);
        if start >= limit || start > index {
            return Err(corrupt());
        }
        let decoded = if self
            .cached
            .as_ref()
            .is_some_and(|frame| frame.start == start)
        {
            self.cached.as_mut()
        } else {
            let frame = view
                .get(&scope.sector(FRAME_FLAG | start))?
                .ok_or_else(corrupt)?;
            let bytes = frame_bytes(&frame)?;
            let sectors = (bytes / SECTOR_BYTES) as u64;
            if !start.is_multiple_of(sectors) || sectors > limit - start {
                return Err(corrupt());
            }
            if self.cached.is_none() {
                self.cached = Some(Decoded {
                    start,
                    decoder: Decoder::new(),
                    bytes: Vec::new(),
                    _memory: view.reserve_memory(DECODER_SCRATCH)?,
                });
            }
            if let Some(decoded) = self.cached.as_mut() {
                decoded
                    .decoder
                    .replace_output(std::mem::take(&mut decoded.bytes))?;
                if let Err(error) = decoded.decoder.decode(ZSTD, &frame[HEADER_BYTES..], bytes) {
                    self.cached = None;
                    return Err(error);
                }
                decoded.bytes = decoded.decoder.take_output();
                decoded.start = start;
            }
            self.cached.as_mut()
        };
        let decoded = decoded.ok_or_else(corrupt)?;
        let off = usize::try_from(index - start)
            .ok()
            .filter(|index| *index < decoded.bytes.len() / SECTOR_BYTES)
            .ok_or_else(corrupt)?
            * SECTOR_BYTES;
        output.copy_from_slice(&decoded.bytes[off..off + SECTOR_BYTES]);
        Ok(())
    }
}

pub(super) fn is_reference(value: Option<&Value>, start: u64) -> bool {
    value.is_some_and(|value| value.as_ref() == start.to_be_bytes())
}

fn corrupt() -> Error {
    Error::Corruption("invalid Cold Block frame or sector reference".into())
}

#[cfg(test)]
mod tests;
