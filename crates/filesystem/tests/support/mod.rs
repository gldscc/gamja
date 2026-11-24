#![allow(dead_code)]
use contracts::BlobPort;
use filesystem::FileSystem;
use metadata::MetadataStore;
use model::{ChunkId, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

pub const BLOCK: usize = 64 * 1024;
pub const DATASET: DatasetId = DatasetId(42);
pub type Fs = FileSystem<MetadataStore, TestBlob>;

const MANIFEST_PREFIX: &[u8] = b"\x81test-blob/m/";
const SLICE_PREFIX: &[u8] = b"\x81test-blob/d/";
const SLICE_BYTES: usize = 64 * 1024 - 32;

pub struct TestBlob {
    store: Arc<volume::Store>,
}

impl TestBlob {
    pub fn new(store: Arc<volume::Store>) -> Self {
        Self { store }
    }

    fn write_tx(&self, f: impl FnOnce(&mut volume::Transaction<'_>) -> Result<()>) -> Result<()> {
        let mut tx = self
            .store
            .begin_write_wait(std::time::Duration::from_secs(2))?;
        f(&mut tx)?;
        tx.commit().map(|_| ())
    }

    pub fn create(path: impl AsRef<Path>) -> Self {
        let store = Arc::new(
            volume::Store::new(
                volume::device::Group::create_image(path, 64 << 20).unwrap(),
                volume::Limits::default(),
            )
            .unwrap(),
        );
        Self { store }
    }

    pub fn corrupt_first_slice(&self) {
        let scan = self.store.scan(Some(SLICE_PREFIX), 1).unwrap();
        let (key, value) = scan
            .entries
            .first()
            .expect("expected stored test blob slice");
        assert!(key.starts_with(SLICE_PREFIX));
        let mut corrupted = value.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        self.store
            .transaction(|tx| tx.put(key, &corrupted))
            .unwrap();
    }

    fn manifest_key(dataset: DatasetId, operation: OperationId) -> Vec<u8> {
        let mut key = Vec::with_capacity(MANIFEST_PREFIX.len() + 24);
        key.extend_from_slice(MANIFEST_PREFIX);
        key.extend_from_slice(&dataset.0.to_be_bytes());
        key.extend_from_slice(&operation.0.to_be_bytes());
        key
    }

    fn slice_key(dataset: DatasetId, operation: OperationId, index: u64) -> Vec<u8> {
        let mut key = Vec::with_capacity(SLICE_PREFIX.len() + 32);
        key.extend_from_slice(SLICE_PREFIX);
        key.extend_from_slice(&dataset.0.to_be_bytes());
        key.extend_from_slice(&operation.0.to_be_bytes());
        key.extend_from_slice(&index.to_be_bytes());
        key
    }

    fn encode_manifest(state: u8, hash: ChunkId, logical_bytes: u64) -> [u8; 41] {
        let mut out = [0u8; 41];
        out[0] = state;
        out[1..33].copy_from_slice(&hash.0);
        out[33..41].copy_from_slice(&logical_bytes.to_be_bytes());
        out
    }

    fn decode_manifest(bytes: &[u8]) -> Result<(u8, ChunkId, u64)> {
        if bytes.len() != 41 {
            return Err(Error::Corruption("invalid test blob manifest".into()));
        }
        Ok((
            bytes[0],
            ChunkId(bytes[1..33].try_into().unwrap()),
            u64::from_be_bytes(bytes[33..41].try_into().unwrap()),
        ))
    }
}

impl BlobPort for TestBlob {
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let hash = ChunkId::from_bytes(&data);
        let logical_bytes = data.len() as u64;
        let mkey = Self::manifest_key(dataset, operation);
        if let Some(existing) = self.store.get(&mkey)? {
            let (state, old_hash, old_len) = Self::decode_manifest(existing.as_slice())?;
            if state == 2 {
                return Err(Error::Conflict("test blob operation was aborted".into()));
            }
            if old_hash != hash || old_len != logical_bytes {
                return Err(Error::Conflict("test blob prepare content mismatch".into()));
            }
            return Ok(PreparedReceipt {
                dataset_id: dataset,
                operation_id: operation,
                content_hash: hash,
                logical_bytes,
            });
        }
        let chunks: Vec<&[u8]> = data.chunks(SLICE_BYTES).collect();
        for (batch_idx, batch) in chunks.chunks(16).enumerate() {
            let base = (batch_idx * 16) as u64;
            self.write_tx(|tx| {
                for (offset, chunk) in batch.iter().enumerate() {
                    let mut encoded = Vec::with_capacity(32 + chunk.len());
                    encoded.extend_from_slice(&ChunkId::from_bytes(chunk).0);
                    encoded.extend_from_slice(chunk);
                    tx.put(
                        &Self::slice_key(dataset, operation, base + offset as u64),
                        &encoded,
                    )?;
                }
                Ok(())
            })?;
        }
        let manifest = Self::encode_manifest(0, hash, logical_bytes);
        self.write_tx(|tx| tx.put(&mkey, &manifest))?;
        Ok(PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash: hash,
            logical_bytes,
        })
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mkey = Self::manifest_key(receipt.dataset_id, receipt.operation_id);
        let manifest = self.store.get(&mkey)?.ok_or(Error::NotFound)?;
        let (state, hash, logical_bytes) = Self::decode_manifest(manifest.as_slice())?;
        if state == 2 {
            return Err(Error::NotFound);
        }
        if hash != receipt.content_hash || logical_bytes != receipt.logical_bytes {
            return Err(Error::Corruption("test blob receipt mismatch".into()));
        }
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("test blob range overflow"))?;
        if end > logical_bytes {
            return Err(Error::InvalidArgument("test blob range out of bounds"));
        }
        if length == 0 {
            return Ok(());
        }
        let first = offset / SLICE_BYTES as u64;
        let last = (end - 1) / SLICE_BYTES as u64;
        for index in first..=last {
            let skey = Self::slice_key(receipt.dataset_id, receipt.operation_id, index);
            let raw = self
                .store
                .get(&skey)?
                .ok_or_else(|| Error::Corruption("missing test blob slice".into()))?;
            let bytes = raw.as_slice();
            if bytes.len() < 32 {
                return Err(Error::Corruption("truncated test blob slice".into()));
            }
            let payload = &bytes[32..];
            if ChunkId::from_bytes(payload).0 != bytes[..32] {
                return Err(Error::Corruption("corrupted test blob slice".into()));
            }
            let slice_origin = index * SLICE_BYTES as u64;
            let start = offset.saturating_sub(slice_origin) as usize;
            let stop = (end - slice_origin).min(payload.len() as u64) as usize;
            output.write_all(&payload[start..stop])?;
        }
        Ok(())
    }

    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        match decision {
            OperationDecision::Pending(_) => Ok(()),
            OperationDecision::Committed(object) => {
                let mkey = Self::manifest_key(object.dataset_id, object.receipt.operation_id);
                let manifest = self.store.get(&mkey)?.ok_or(Error::NotFound)?;
                let (state, hash, len) = Self::decode_manifest(manifest.as_slice())?;
                if state == 2 {
                    return Err(Error::Conflict("test blob already aborted".into()));
                }
                if hash != object.receipt.content_hash || len != object.receipt.logical_bytes {
                    return Err(Error::Conflict("test blob commit receipt mismatch".into()));
                }
                let updated = Self::encode_manifest(1, hash, len);
                self.write_tx(|tx| tx.put(&mkey, &updated))
            }
            OperationDecision::Aborted(request) => {
                let mkey = Self::manifest_key(request.dataset_id, request.operation_id);
                let existing = self.store.get(&mkey)?;
                let count = if let Some(existing) = existing {
                    let (state, _, len) = Self::decode_manifest(existing.as_slice())?;
                    if state == 1 {
                        return Err(Error::Conflict("test blob already committed".into()));
                    }
                    (len as usize).div_ceil(SLICE_BYTES) as u64
                } else {
                    0
                };
                for batch_start in (0..count).step_by(64) {
                    let batch_end = (batch_start + 64).min(count);
                    self.write_tx(|tx| {
                        for index in batch_start..batch_end {
                            tx.delete(&Self::slice_key(
                                request.dataset_id,
                                request.operation_id,
                                index,
                            ))?;
                        }
                        Ok(())
                    })?;
                }
                let aborted = Self::encode_manifest(2, ChunkId([0; 32]), 0);
                self.write_tx(|tx| tx.put(&mkey, &aborted))
            }
        }
    }
}

pub fn create_store(root: &Path) -> Arc<volume::Store> {
    Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(root.join("pool.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    )
}

pub fn open_store(root: &Path) -> Arc<volume::Store> {
    Arc::new(
        volume::Store::new(
            volume::device::Group::open(&[root.join("pool.img")]).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    )
}

pub fn create(root: &Path) -> Fs {
    create_with_blob(root).0
}

pub fn create_with_blob(root: &Path) -> (Fs, Arc<TestBlob>) {
    let store = create_store(root);
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(TestBlob::new(store.clone()));
    let fs = FileSystem::initialize(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        metadata,
        blob.clone(),
    )
    .unwrap();
    (fs, blob)
}

pub fn open(root: &Path) -> Fs {
    let store = open_store(root);
    let metadata = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(TestBlob::new(store.clone()));
    FileSystem::open_database(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        metadata,
        blob,
    )
    .unwrap()
}

pub fn bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut result = Vec::with_capacity(length);
    for _ in 0..length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        result.push(state as u8);
    }
    result
}

pub fn read(fs: &Fs, inode: u64) -> Vec<u8> {
    let size = fs.getattr(inode).unwrap().size as usize;
    let mut result = vec![0; size];
    let mut offset = 0;
    while offset < size {
        let count = (size - offset).min(BLOCK);
        assert_eq!(
            fs.read(inode, offset as u64, &mut result[offset..offset + count])
                .unwrap(),
            count
        );
        offset += count;
    }
    result
}
