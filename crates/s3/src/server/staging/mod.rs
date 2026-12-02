//! Bounded request-body staging: streaming `PreparingPut`, reserved `PutBuffer`, and bounded spill fallback.

use std::{fs, io::Read, path::Path, sync::Arc};

use crate::server::{Config, internal};

mod hashes;
mod preparation;
mod quota;
mod receive;
#[cfg(test)]
mod tests;

pub(crate) use quota::Quota;

pub(crate) enum StagedBacking {
    Empty,
    Buffered(PutBuffer),
    Prepared(Box<dyn contracts::puts::PreparingPut>),
    Spill(tempfile::NamedTempFile),
}

pub(crate) struct StagedBody {
    pub(super) backing: StagedBacking,
    pub bytes: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub crc32: u32,
    pub crc32c: Option<String>,
    pub crc64nvme: Option<String>,
    quota: Arc<Quota>,
}

pub(super) enum PutMemory {
    Generic(Box<dyn Send>),
    Native(Box<dyn std::any::Any + Send>),
    Owner(contracts::puts::BufferedPut),
}

pub(crate) struct PutBuffer {
    pub(crate) data: Vec<u8>,
    pub(super) expected: u64,
    memory: PutMemory,
}

impl PutBuffer {
    pub(super) fn with_capacity(length: usize, memory: PutMemory) -> Option<Self> {
        let mut data = Vec::new();
        data.try_reserve_exact(length).ok()?;
        if data.capacity() > length {
            return None;
        }
        Some(Self {
            data,
            expected: length as u64,
            memory,
        })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub(crate) fn publish(
        self,
        storage: &dyn contracts::ObjectService,
        dataset: model::DatasetId,
        key: &str,
        condition: model::ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<model::ObjectInfo> {
        match self.memory {
            PutMemory::Generic(_memory) => {
                storage.put_object_bytes(dataset, key, &self.data, condition, metadata)
            }
            PutMemory::Native(memory) => storage.put_verified_buffered(
                dataset,
                key,
                contracts::puts::VerifiedBufferedPut::new(
                    self.data,
                    self.expected as usize,
                    memory,
                )?,
                condition,
                metadata,
            ),
            PutMemory::Owner(plan) => plan.publish(self.data, condition, metadata),
        }
    }
}

pub(crate) fn reserve_buffered(
    config: &Config,
    length: usize,
    allow_native: bool,
) -> Option<PutBuffer> {
    if length == 0
        || length > contracts::MAX_BUFFERED_PUT_BYTES
        || length as u64 > config.limits.max_object_bytes
    {
        return None;
    }
    let memory = if allow_native && let Some(reserve) = &config.admission.put_memory_reserve {
        PutMemory::Native(reserve(length).ok()?)
    } else {
        PutMemory::Generic(config.admission.memory_reserve.as_ref()?(length).ok()?)
    };
    PutBuffer::with_capacity(length, memory)
}

pub(crate) enum StagedReader {
    Empty,
    Spill(fs::File),
}

impl Read for StagedReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Empty => Ok(0),
            Self::Spill(file) => file.read(output),
        }
    }
}

impl StagedBody {
    fn with_backing(quota: Arc<Quota>, backing: StagedBacking) -> Self {
        Self {
            backing,
            bytes: 0,
            md5: [0; 16],
            sha256: [0; 32],
            crc32: 0,
            crc32c: None,
            crc64nvme: None,
            quota,
        }
    }

    pub(crate) fn empty(quota: Arc<Quota>) -> Self {
        Self::with_backing(quota, StagedBacking::Empty)
    }

    pub(crate) fn new_spill(path: &Path, quota: Arc<Quota>) -> s3s::S3Result<Self> {
        let file = tempfile::NamedTempFile::new_in(path).map_err(internal)?;
        Ok(Self::with_backing(quota, StagedBacking::Spill(file)))
    }

    pub(crate) fn reader(&self) -> s3s::S3Result<StagedReader> {
        match &self.backing {
            StagedBacking::Spill(file) => file.reopen().map(StagedReader::Spill).map_err(internal),
            StagedBacking::Empty if self.bytes == 0 => Ok(StagedReader::Empty),
            _ => Err(s3s::s3_error!(
                InternalError,
                "Missing nonempty staged body"
            )),
        }
    }

    pub(crate) fn spill_file_mut(&mut self) -> Option<&mut fs::File> {
        match &mut self.backing {
            StagedBacking::Spill(file) => Some(file.as_file_mut()),
            _ => None,
        }
    }

    pub(crate) fn set_buffered(&mut self, buffer: PutBuffer) {
        self.backing = StagedBacking::Buffered(buffer);
    }

    pub(crate) fn take_buffered(&mut self) -> Option<PutBuffer> {
        match std::mem::replace(&mut self.backing, StagedBacking::Empty) {
            StagedBacking::Buffered(buffer) => Some(buffer),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn take_prepared(&mut self) -> Option<Box<dyn contracts::puts::PreparingPut>> {
        match std::mem::replace(&mut self.backing, StagedBacking::Empty) {
            StagedBacking::Prepared(put) => Some(put),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn reserve_output(&mut self, length: u64) -> s3s::S3Result<()> {
        self.quota.reserve(length)?;
        self.bytes = length;
        Ok(())
    }

    /// Transfer the existing local charge to a durable multipart reservation; any transient backing still drops.
    pub(crate) fn handoff(&mut self) {
        self.bytes = 0;
    }
}

impl Drop for StagedBody {
    fn drop(&mut self) {
        self.backing = StagedBacking::Empty;
        self.quota.release(self.bytes);
    }
}
