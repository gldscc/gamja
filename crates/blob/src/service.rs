use crate::{
    chunking, compression,
    format::{self, corrupt},
    manifest, pack,
    recovery::{self, Generation},
};
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, TryLockError},
};

const MAX_ACTIVE: usize = 4;
#[derive(Default)]
struct ActivityState {
    active: usize,
    maintenance: bool,
    failed_publication: bool,
}
pub(crate) struct Permit<'a> {
    state: &'a Mutex<ActivityState>,
    maintenance: bool,
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if self.maintenance {
                state.maintenance = false
            } else {
                state.active -= 1;
            }
        }
    }
}

pub struct BlobStore {
    pub(crate) root: PathBuf,
    _owner: File,
    state: Mutex<ActivityState>,
    pub(crate) data: RwLock<Arc<Generation>>,
    stripes: [Mutex<()>; 64],
}
impl BlobStore {
    pub fn create(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        fs::create_dir(root)?;
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(root.join("owner.lock"))?;
        lock(&owner)?;
        owner.sync_all()?;
        let data = recovery::initialize(root)?;
        format::sync_directory(root)?;
        format::sync_directory(
            root.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        Ok(Self::new(root, owner, data))
    }
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("owner.lock"))?;
        lock(&owner)?;
        Ok(Self::new(root, owner, recovery::open(root)?))
    }
    fn new(root: &Path, owner: File, data: Arc<Generation>) -> Self {
        Self {
            root: root.to_path_buf(),
            _owner: owner,
            state: Mutex::new(ActivityState::default()),
            data: RwLock::new(data),
            stripes: std::array::from_fn(|_| Mutex::new(())),
        }
    }
    pub(crate) fn enter(&self) -> Result<Permit<'_>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| corrupt("activity state poisoned"))?;
        if state.failed_publication {
            return Err(Error::OutcomeUnknown(
                "reopen Blob store after uncertain generation publication".into(),
            ));
        }
        if state.maintenance || state.active >= MAX_ACTIVE {
            return Err(Error::ResourceExhausted(
                "Blob operation/maintenance admission limit reached".into(),
            ));
        }
        state.active += 1;
        Ok(Permit {
            state: &self.state,
            maintenance: false,
        })
    }
    pub(crate) fn maintenance(&self) -> Result<Permit<'_>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| corrupt("activity state poisoned"))?;
        if state.failed_publication {
            return Err(Error::OutcomeUnknown(
                "reopen Blob store after uncertain generation publication".into(),
            ));
        }
        if state.maintenance || state.active != 0 {
            return Err(Error::ResourceExhausted(
                "Blob has active readers/writers".into(),
            ));
        }
        state.maintenance = true;
        Ok(Permit {
            state: &self.state,
            maintenance: true,
        })
    }
    pub(crate) fn generation(&self) -> Result<Arc<Generation>> {
        Ok(self
            .data
            .read()
            .map_err(|_| corrupt("generation lock poisoned"))?
            .clone())
    }
    pub(crate) fn publication_failed(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.failed_publication = true;
        }
    }
    fn stripe(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<std::sync::MutexGuard<'_, ()>> {
        let index = ((dataset.0 as usize) ^ (operation.0 as usize)) % self.stripes.len();
        self.stripes[index].try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::ResourceExhausted("operation stripe is busy".into()),
            TryLockError::Poisoned(_) => corrupt("operation stripe poisoned"),
        })
    }
    pub(crate) fn path(&self, dataset: DatasetId, operation: OperationId, suffix: &str) -> PathBuf {
        self.root
            .join("manifests")
            .join(format!("{:016x}-{:032x}.{suffix}", dataset.0, operation.0))
    }
    pub(crate) fn marker(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        committed: bool,
    ) -> Result<Option<PreparedReceipt>> {
        let suffix = if committed { "committed" } else { "aborted" };
        let magic = if committed {
            format::COMMITTED_MAGIC
        } else {
            format::ABORTED_MAGIC
        };
        let mut file = match File::open(self.path(dataset, operation, suffix)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if file.metadata()?.len() != format::RECEIPT_BYTES as u64 {
            return Err(corrupt("decision marker length mismatch"));
        }
        let mut b = [0; format::RECEIPT_BYTES];
        format::read_exact(&mut file, &mut b)?;
        let receipt = format::decode_receipt(&b, magic)?;
        if receipt.dataset_id != dataset || receipt.operation_id != operation {
            return Err(corrupt("decision marker identity mismatch"));
        }
        Ok(Some(receipt))
    }
    pub(crate) fn manifest(&self, receipt: &PreparedReceipt) -> Result<manifest::Reader> {
        if self
            .marker(receipt.dataset_id, receipt.operation_id, false)?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let reader = manifest::Reader::open(&self.path(
            receipt.dataset_id,
            receipt.operation_id,
            "manifest",
        ))
        .map_err(|e| match e {
            Error::Io(e) if e.kind() == io::ErrorKind::NotFound => Error::NotFound,
            e => e,
        })?;
        if reader.receipt != *receipt {
            return Err(corrupt("receipt differs from Manifest"));
        }
        Ok(reader)
    }
}
impl BlobPort for BlobStore {
    fn supports_coalesced_reads(&self) -> bool {
        true
    }

    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let _permit = self.enter()?;
        let _operation = self.stripe(dataset, operation)?;
        let data = self.generation()?;
        if self.marker(dataset, operation, false)?.is_some() {
            return Err(Error::Conflict("operation was aborted".into()));
        }
        let destination = self.path(dataset, operation, "manifest");
        if destination.try_exists()? {
            let mut existing = manifest::Reader::open(&destination)?;
            let receipt = existing.receipt.clone();
            if receipt.dataset_id != dataset || receipt.operation_id != operation {
                return Err(corrupt("Manifest identity mismatch"));
            }
            let mut hash = blake3::Hasher::new();
            let mut bytes = 0u64;
            let mut record_index = 0u64;
            chunking::stream(input, |chunk| {
                if record_index >= existing.records {
                    return Err(Error::Conflict(
                        "operation ID reused with different content".into(),
                    ));
                }
                let record = existing.record(record_index)?;
                if record.offset != bytes
                    || record.length as usize != chunk.len()
                    || record.hash != ChunkId::from_bytes(chunk)
                {
                    return Err(Error::Conflict(
                        "operation ID reused with different content".into(),
                    ));
                }
                let location = data.index.get(dataset, record.hash)?.ok_or_else(|| {
                    Error::Conflict("operation content was collected or is unavailable".into())
                })?;
                if pack::read(&data.packs, dataset, record.hash, location)? != chunk {
                    return Err(corrupt("digest collision or incorrect prepared content"));
                }
                hash.update(chunk);
                bytes = bytes
                    .checked_add(chunk.len() as u64)
                    .ok_or(Error::InvalidArgument("input length overflow"))?;
                record_index += 1;
                Ok(())
            })?;
            if *hash.finalize().as_bytes() != receipt.content_hash.0
                || bytes != receipt.logical_bytes
                || record_index != existing.records
            {
                return Err(Error::Conflict(
                    "operation ID reused with different content".into(),
                ));
            }
            format::sync_directory(&self.root.join("manifests"))?;
            return Ok(receipt);
        }
        if self.marker(dataset, operation, true)?.is_some() {
            return Err(Error::Conflict(
                "committed operation Manifest was collected".into(),
            ));
        }
        let temporary = self.path(dataset, operation, "partial");
        let mut writer = manifest::Writer::create(&temporary)?;
        let mut hasher = blake3::Hasher::new();
        let mut logical_bytes = 0u64;
        let mut compressor = None;
        chunking::stream(input, |chunk| {
            let hash = ChunkId::from_bytes(chunk);
            hasher.update(chunk);
            let mut inserted = false;
            let location = data.index.get_or_insert(dataset, hash, || {
                if compressor.is_none() {
                    compressor = Some(compression::Compressor::new()?)
                }
                let (codec, payload) = compressor.as_mut().unwrap().encode(chunk)?;
                // The corresponding global index-shard lock serializes this shared append Pack.
                let location =
                    pack::Writer::open(&data.packs, dataset, OperationId(u128::from(hash.0[0])))?
                        .append(hash, chunk.len() as u32, codec, payload)?;
                inserted = true;
                Ok(location)
            })?;
            if location.logical as usize != chunk.len() {
                return Err(corrupt("existing digest has a different logical length"));
            }
            if !inserted && pack::read(&data.packs, dataset, hash, location)? != chunk {
                return Err(corrupt("digest collision or incorrect existing chunk"));
            }
            writer.append(manifest::Record {
                offset: logical_bytes,
                length: chunk.len() as u32,
                hash,
            })?;
            logical_bytes = logical_bytes
                .checked_add(chunk.len() as u64)
                .ok_or(Error::InvalidArgument("object length overflow"))?;
            Ok(())
        })?;
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash: ChunkId(*hasher.finalize().as_bytes()),
            logical_bytes,
        };
        writer.finish(&receipt)?;
        fs::rename(temporary, destination)?;
        format::sync_directory(&self.root.join("manifests")).map_err(|e| {
            Error::OutcomeUnknown(format!("Manifest published but sync failed: {e}"))
        })?;
        Ok(receipt)
    }
    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range overflow"))?;
        if end > receipt.logical_bytes {
            return Err(Error::InvalidArgument("range exceeds object length"));
        }
        let _permit = self.enter()?;
        let data = self.generation()?;
        let mut manifest = self.manifest(receipt)?;
        if length == 0 {
            if receipt.logical_bytes == 0 && receipt.content_hash != ChunkId::from_bytes(&[]) {
                return Err(corrupt("empty object digest mismatch"));
            }
            return Ok(());
        }
        let mut whole_hash = if offset == 0 && end == receipt.logical_bytes {
            Some(blake3::Hasher::new())
        } else {
            None
        };
        let mut index = manifest.find(offset)?;
        let mut position = offset;
        while position < end {
            let record = manifest.record(index)?;
            if record.offset > position || record.offset + u64::from(record.length) <= position {
                return Err(corrupt("Manifest does not cover requested bytes"));
            }
            let location = data
                .index
                .get(receipt.dataset_id, record.hash)?
                .ok_or_else(|| corrupt("Manifest references a missing chunk"))?;
            if location.logical != record.length {
                return Err(corrupt("Manifest/index chunk length differs"));
            }
            let chunk = pack::read(&data.packs, receipt.dataset_id, record.hash, location)?;
            if let Some(hash) = &mut whole_hash {
                hash.update(&chunk);
            }
            let to = (record.offset + u64::from(record.length)).min(end);
            output.write_all(
                &chunk[(position - record.offset) as usize..(to - record.offset) as usize],
            )?;
            position = to;
            index += 1;
            if position < end && manifest.record(index)?.offset != position {
                return Err(corrupt("Manifest range is not contiguous"));
            }
        }
        if let Some(hash) = whole_hash
            && *hash.finalize().as_bytes() != receipt.content_hash.0
        {
            return Err(corrupt("whole-object digest mismatch"));
        }
        Ok(())
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        let _permit = self.enter()?;
        match decision {
            OperationDecision::Pending(_) => Ok(()),
            OperationDecision::Committed(object) => {
                let receipt = &object.receipt;
                let _operation = self.stripe(receipt.dataset_id, receipt.operation_id)?;
                if object.dataset_id != receipt.dataset_id || object.generation == 0 {
                    return Err(Error::InvalidArgument("invalid committed identity"));
                }
                if self
                    .marker(receipt.dataset_id, receipt.operation_id, false)?
                    .is_some()
                {
                    return Err(Error::Conflict("cannot commit aborted operation".into()));
                }
                if let Some(old) = self.marker(receipt.dataset_id, receipt.operation_id, true)? {
                    if old != *receipt {
                        return Err(Error::Conflict("committed receipt differs".into()));
                    }
                    // Notification replay is independent of historical payload retention.
                    return format::sync_directory(&self.root.join("manifests"));
                }
                let data = self.generation()?;
                let mut manifest = self.manifest(receipt)?;
                manifest.validate(|record| {
                    if data.index.get(receipt.dataset_id, record.hash)?.is_none() {
                        return Err(Error::Conflict(
                            "committed operation content was collected".into(),
                        ));
                    }
                    Ok(())
                })?;
                format::atomic_write(
                    &self.path(receipt.dataset_id, receipt.operation_id, "committed"),
                    &format::encode_receipt(receipt, format::COMMITTED_MAGIC),
                )
            }
            OperationDecision::Aborted(request) => {
                let dataset = request.dataset_id;
                let operation = request.operation_id;
                let _operation = self.stripe(dataset, operation)?;
                if self.marker(dataset, operation, true)?.is_some() {
                    return Err(Error::Conflict("cannot abort committed operation".into()));
                }
                if self.marker(dataset, operation, false)?.is_none() {
                    let receipt = PreparedReceipt {
                        dataset_id: dataset,
                        operation_id: operation,
                        content_hash: ChunkId([0; 32]),
                        logical_bytes: 0,
                    };
                    format::atomic_write(
                        &self.path(dataset, operation, "aborted"),
                        &format::encode_receipt(&receipt, format::ABORTED_MAGIC),
                    )?;
                }
                format::remove(&self.path(dataset, operation, "manifest"))?;
                format::remove(&self.path(dataset, operation, "partial"))?;
                // Chunk payload may already be shared by another stage. Only tracing GC reclaims it.
                format::sync_directory(&self.root.join("manifests"))
            }
        }
    }
}
fn lock(file: &File) -> Result<()> {
    file.try_lock().map_err(|e| {
        Error::Conflict(format!(
            "Blob directory already owned or cannot be locked: {e}"
        ))
    })
}
