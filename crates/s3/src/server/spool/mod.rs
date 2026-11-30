use std::{fs, io::Read, path::Path, sync::Arc};

mod preparation;
mod quota;
#[cfg(test)]
mod tests;
mod write;

pub(crate) use quota::Quota;

pub(crate) enum SpoolBacking {
    Empty,
    File(tempfile::NamedTempFile),
    Buffered(PutBuffer),
    Prepared(Box<dyn contracts::puts::PreparingPut>),
}

pub(crate) struct Spool {
    pub(super) backing: SpoolBacking,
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
    pub(super) data: Vec<u8>,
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

pub(crate) enum SpoolReader {
    Empty,
    File(fs::File),
}

impl Read for SpoolReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Empty => Ok(0),
            Self::File(file) => file.read(output),
        }
    }
}

impl Spool {
    fn with_backing(quota: Arc<Quota>, backing: SpoolBacking) -> Self {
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

    pub(super) fn empty(quota: Arc<Quota>) -> Self {
        Self::with_backing(quota, SpoolBacking::Empty)
    }

    pub fn new(path: &Path, quota: Arc<Quota>) -> s3s::S3Result<Self> {
        let file = tempfile::NamedTempFile::new_in(path).map_err(internal)?;
        Ok(Self::with_backing(quota, SpoolBacking::File(file)))
    }

    pub fn reader(&self) -> s3s::S3Result<SpoolReader> {
        match &self.backing {
            SpoolBacking::File(file) => file.reopen().map(SpoolReader::File).map_err(internal),
            SpoolBacking::Empty if self.bytes == 0 => Ok(SpoolReader::Empty),
            _ => Err(s3s::s3_error!(InternalError, "Missing nonempty spool")),
        }
    }

    pub(crate) fn file_mut(&mut self) -> Option<&mut fs::File> {
        match &mut self.backing {
            SpoolBacking::File(file) => Some(file.as_file_mut()),
            _ => None,
        }
    }

    pub(crate) fn take_buffered(&mut self) -> Option<PutBuffer> {
        match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::Buffered(buffer) => Some(buffer),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn take_prepared(&mut self) -> Option<Box<dyn contracts::puts::PreparingPut>> {
        match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::Prepared(put) => Some(put),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub fn persist(mut self, path: &Path) -> s3s::S3Result<()> {
        let parent = path.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
        let previous = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let file = match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::File(file) => file,
            // Reference multipart keeps real data files, including durable empty parts.
            SpoolBacking::Empty if self.bytes == 0 => {
                tempfile::NamedTempFile::new_in(parent).map_err(internal)?
            }
            _ => return Err(s3s::s3_error!(InternalError, "Missing nonempty spool")),
        };
        file.as_file().sync_all().map_err(internal)?;
        file.persist(path).map_err(internal)?;
        self.bytes = 0;
        self.quota.release(previous);
        sync_dir(parent)
    }

    pub fn reserve_output(&mut self, length: u64) -> s3s::S3Result<()> {
        self.quota.reserve(length)?;
        self.bytes = length;
        Ok(())
    }

    /// Transfer the existing local charge to a durable native reservation; the transient file still drops.
    pub fn handoff(&mut self) {
        self.bytes = 0;
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.backing = SpoolBacking::Empty;
        self.quota.release(self.bytes);
    }
}

pub(crate) fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> s3s::S3Result<T> {
    let file = fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            s3s::s3_error!(NoSuchUpload)
        } else {
            internal(error)
        }
    })?;
    if file.metadata().map_err(internal)?.len() > 64 * 1024 {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid persisted S3 metadata"
        ));
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(internal)?;
    serde_json::from_slice(&bytes).map_err(internal)
}

pub(crate) fn sync_dir(path: &Path) -> s3s::S3Result<()> {
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(internal)
}

pub(crate) fn internal(_error: impl std::fmt::Display) -> s3s::S3Error {
    s3s::s3_error!(InternalError)
}

pub(crate) fn random_id() -> s3s::S3Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(internal)?;
    Ok(hex::encode(bytes))
}

pub(crate) fn safe_id(id: &str) -> s3s::S3Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(())
}
