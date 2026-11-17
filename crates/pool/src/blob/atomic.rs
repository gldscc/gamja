use super::{
    BASE_WORK_BYTES, MAX_ATOMIC_BLOBS, MAX_ATOMIC_BYTES, MAX_SMALL_BYTES, NativeBlob,
    encoded::{Chunk, Context},
    format::{Stage, StageKind},
    keys,
};
use ::blob::chunking;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::mem::size_of;
use volume::{Transaction, budget::MemoryLease};

pub struct EncodedBlob {
    pub(crate) store_id: [u8; 16],
    pub(crate) dataset: DatasetId,
    pub(crate) hash: ChunkId,
    pub(crate) logical: u64,
    pub(crate) chunks: Vec<Chunk>,
    pub(super) _memory: MemoryLease,
}
impl EncodedBlob {
    pub fn dataset(&self) -> DatasetId {
        self.dataset
    }
    pub fn content_hash(&self) -> ChunkId {
        self.hash
    }
    pub fn logical_bytes(&self) -> u64 {
        self.logical
    }
}
impl NativeBlob {
    /// Encode trusted small data before acquiring the Store writer. Retained payload remains budget-leased.
    pub fn encode_small(&self, dataset: DatasetId, bytes: &[u8]) -> Result<EncodedBlob> {
        let mut compressor = None;
        let encoded = self.encode_small_with_context(dataset, bytes, &mut compressor)?;
        drop(compressor);
        Ok(encoded)
    }
    /// Reuse only request-local codec state; each block retains its own snapshot/active checks.
    pub(crate) fn encode_many_small(
        &self,
        dataset: DatasetId,
        blocks: &[&[u8]],
    ) -> Result<Vec<EncodedBlob>> {
        if blocks.is_empty()
            || blocks.len() > MAX_ATOMIC_BLOBS
            || blocks
                .iter()
                .try_fold(0usize, |sum, block| sum.checked_add(block.len()))
                .is_none_or(|sum| sum > MAX_ATOMIC_BYTES)
        {
            return Err(Error::ResourceExhausted(
                "native atomic Blob batch exceeds limits".into(),
            ));
        }
        if blocks.iter().any(|block| block.len() > MAX_SMALL_BYTES) {
            return Err(Error::InvalidArgument("atomic native input exceeds 1 MiB"));
        }
        let mut compressor = None;
        let mut encoded = Vec::with_capacity(blocks.len());
        for block in blocks {
            encoded.push(self.encode_small_with_context(dataset, block, &mut compressor)?);
        }
        drop(compressor);
        Ok(encoded)
    }
    fn encode_small_with_context(
        &self,
        dataset: DatasetId,
        bytes: &[u8],
        compressor: &mut Option<Context>,
    ) -> Result<EncodedBlob> {
        if bytes.len() > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument("atomic native input exceeds 1 MiB"));
        }
        let _active = self.enter()?;
        let mut memory = self.inner.store.reserve_memory(BASE_WORK_BYTES)?;
        let snapshot = self.inner.store.snapshot()?;
        let mut chunks = Vec::new();
        chunking::slice(bytes, |raw| {
            chunks.push(Chunk::encode(
                &snapshot,
                dataset,
                raw,
                compressor,
                &self.inner.store,
            )?);
            Ok(())
        })?;
        drop(snapshot);
        let hash = match chunks.as_slice() {
            [chunk] if chunk.logical as usize == bytes.len() => chunk.hash,
            _ => ChunkId::from_bytes(bytes),
        };
        let retained = chunks
            .iter()
            .map(|chunk| {
                chunk
                    .payload
                    .as_ref()
                    .map_or(0, |payload| payload.bytes.capacity())
            })
            .sum::<usize>()
            + chunks.capacity() * size_of::<Chunk>()
            + size_of::<EncodedBlob>()
            + 512;
        memory.resize(retained)?;
        Ok(EncodedBlob {
            store_id: self.inner.store.id(),
            dataset,
            hash,
            logical: bytes.len() as u64,
            chunks,
            _memory: memory,
        })
    }
    /// Refresh a prepared plan without a writer or mutations. Its owning participant must keep
    /// a Snapshot pin from before encoding so verified source locators cannot be reclaimed.
    pub(crate) fn refresh_encoded(&self, encoded: &mut [EncodedBlob]) -> Result<()> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        for blob in encoded {
            if blob.store_id != self.inner.store.id() {
                return Err(Error::InvalidArgument(
                    "encoded data belongs to another pool",
                ));
            }
            for chunk in &mut blob.chunks {
                match super::read::lookup(&snapshot, blob.dataset, chunk.hash)? {
                    Some(location) if chunk.verified != Some(location) => {
                        chunk.verify(&snapshot, location)?
                    }
                    None if chunk.verified.is_some() => {
                        return Err(Error::Conflict(
                            "verified native chunk was retired; prepare again".into(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Receipt is not externally valid until the caller commits the authoritative transaction.
    pub fn prepare_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &EncodedBlob,
    ) -> Result<PreparedReceipt> {
        let mut receipts = self.prepare_many_encoded_in(tx, &[encoded])?;
        Ok(receipts.remove(0))
    }
    /// Append all encoded payload first, then index/Manifest/stage metadata in the caller's root.
    pub fn prepare_many_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        let _memory = self.inner.store.reserve_memory(256 * 1024)?;
        if tx.id() != self.inner.store.id() || encoded.iter().any(|blob| blob.store_id != tx.id()) {
            return Err(Error::InvalidArgument(
                "encoded data and transaction belong to different native pools",
            ));
        }
        if encoded.is_empty()
            || encoded.len() > MAX_ATOMIC_BLOBS
            || encoded
                .iter()
                .try_fold(0u64, |sum, blob| sum.checked_add(blob.logical))
                .is_none_or(|sum| sum > MAX_ATOMIC_BYTES as u64)
            || encoded.iter().map(|blob| blob.chunks.len()).sum::<usize>() > 128
        {
            return Err(Error::ResourceExhausted(
                "native atomic Blob batch exceeds limits".into(),
            ));
        }
        let mut next = match tx.get(&keys::operation_counter())? {
            Some(bytes) => {
                if bytes.len() != 16 {
                    return Err(super::format::corrupt("invalid native operation counter"));
                }
                u128::from_be_bytes(bytes.as_ref().try_into().unwrap())
            }
            None => 1,
        };
        let mut operations = Vec::with_capacity(encoded.len());
        for blob in encoded {
            let mut chosen = None;
            for _ in 0..128 {
                if next == 0 || next >= (1u128 << 127) {
                    return Err(Error::ResourceExhausted(
                        "native internal operation IDs exhausted".into(),
                    ));
                }
                let operation = OperationId((1u128 << 127) | next);
                next += 1;
                if let Some(value) = tx.get(&keys::stage(blob.dataset, operation))? {
                    Stage::decode(value.as_ref())?;
                    continue;
                }
                chosen = Some(operation);
                break;
            }
            operations.push(chosen.ok_or_else(|| {
                Error::ResourceExhausted(
                    "native internal operation ID collision budget exceeded".into(),
                )
            })?);
        }
        let sources: Vec<_> = encoded
            .iter()
            .map(|blob| (blob.dataset, blob.chunks.as_slice()))
            .collect();
        let plan = super::batch::plan(tx, &sources)?.ready()?;
        let assignments = super::batch::append_and_publish(tx, &sources, plan)?;
        let mut receipts = Vec::with_capacity(encoded.len());
        for ((blob, operation), handles) in encoded.iter().zip(operations).zip(assignments) {
            super::batch::write_manifest(tx, blob.dataset, operation, 0, &blob.chunks, &handles)?;
            let stage = Stage {
                kind: StageKind::Committed,
                epoch: 1,
                logical: blob.logical,
                chunks: blob.chunks.len() as u64,
                hash: blob.hash,
            };
            tx.put(&keys::stage(blob.dataset, operation), &stage.encode())?;
            receipts.push(stage.receipt(blob.dataset, operation)?);
        }
        tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        Ok(receipts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::BlobPort;
    use std::{
        io::{Read, Seek, SeekFrom, Write},
        sync::{Arc, atomic::Ordering},
    };

    #[test]
    fn request_local_shared_context_preserves_frames_receipts_and_error_lease_cleanup() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("codec.img");
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(&path, 64 << 20)?,
            volume::Limits {
                cache_bytes: 0,
                ..Default::default()
            },
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(9);
        let mut first = vec![0; 65536];
        blake3::Hasher::new()
            .update(b"request-local-raw-codec-test")
            .finalize_xof()
            .fill(&mut first);
        let expected_first = first.clone();
        let second = vec![8; 16384];
        let baseline = store.budget_stats().used_bytes;
        let count = super::super::encoded::created_contexts();
        let independent = [
            blob.encode_small(dataset, &first)?,
            blob.encode_small(dataset, &second)?,
        ];
        assert_eq!(super::super::encoded::created_contexts() - count, 2);
        let count = super::super::encoded::created_contexts();
        let shared = blob.encode_many_small(dataset, &[&first, &second])?;
        assert_eq!(super::super::encoded::created_contexts() - count, 1);
        for (a, b) in independent.iter().zip(&shared) {
            assert_eq!(a.hash, b.hash);
            assert_eq!(a.logical, b.logical);
            assert_eq!(a.chunks.len(), b.chunks.len());
            for (a, b) in a.chunks.iter().zip(&b.chunks) {
                assert_eq!(a.hash, b.hash);
                let (a, b) = (a.payload.as_ref().unwrap(), b.payload.as_ref().unwrap());
                assert_eq!(a.codec, b.codec);
                assert_eq!(
                    a.bytes, b.bytes,
                    "shared context emits independent identical frames"
                );
            }
        }
        assert!(
            shared[0]
                .chunks
                .iter()
                .any(|chunk| chunk.payload.as_ref().unwrap().codec == ::blob::compression::RAW)
        );
        drop(independent);
        first.fill(0); // Encoded RAW payloads own their bytes, independently of both input and ctx.
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + shared.iter().map(|b| b._memory.bytes()).sum::<usize>(),
            "codec workspace lease drops before publication"
        );
        assert_eq!(store.activity().read_views, 0);
        let mut tx = store.begin_write()?;
        let receipts = blob.prepare_many_encoded_in(&mut tx, &[&shared[0], &shared[1]])?;
        tx.commit()?;
        drop(shared);
        for (receipt, expected) in receipts.iter().zip([&expected_first, &second]) {
            let mut actual = Vec::new();
            blob.read_range(receipt, 0, receipt.logical_bytes, &mut actual)?;
            assert_eq!(&actual, expected);
        }
        let count = super::super::encoded::created_contexts();
        let oversized = vec![0; MAX_SMALL_BYTES + 1];
        assert!(matches!(
            blob.encode_many_small(dataset, &[&oversized]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(
            blob.encode_many_small(dataset, &[&b""[..]; MAX_ATOMIC_BLOBS + 1])
                .is_err()
        );
        assert!(
            blob.encode_many_small(dataset, &[&oversized[..MAX_SMALL_BYTES]; 3])
                .is_err()
        );
        assert_eq!(
            super::super::encoded::created_contexts(),
            count,
            "invalid batch rejected before codec creation"
        );
        // Fail in the second block, after the first has allocated shared codec/payload state.
        let mut manifest = blob.manifest(&receipts[1])?;
        let chunk = manifest.next_chunk()?.unwrap();
        let locator = manifest.locator(chunk.handle)?;
        drop(manifest);
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        let offset =
            volume::format::physical(locator.address)? + u64::from(locator.stored_bytes) - 1;
        file.seek(SeekFrom::Start(offset))?;
        let mut byte = [0];
        file.read_exact(&mut byte)?;
        byte[0] ^= 128;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&byte)?;
        file.sync_all()?;
        drop(file);
        let baseline = store.budget_stats().used_bytes;
        let generation = store.generation()?;
        assert!(matches!(
            blob.encode_many_small(dataset, &[&vec![9; 65536], &second]),
            Err(Error::Corruption(_))
        ));
        assert_eq!(store.budget_stats().used_bytes, baseline);
        assert_eq!(store.generation()?, generation);
        assert_eq!(store.activity().read_views, 0);
        assert_eq!(blob.inner.active.load(Ordering::Acquire), 0);
        Ok(())
    }
}
