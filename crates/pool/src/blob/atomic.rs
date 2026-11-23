use super::{
    BASE_WORK_BYTES, MAX_ATOMIC_BLOBS, MAX_ATOMIC_BYTES, MAX_SMALL_BYTES, NativeBlob,
    encoded::{Chunk, Context, Payload, RawInput},
    format::{Stage, StageKind},
    keys,
};
use ::blob::chunking;
use bytes::Bytes;
use model::{ChunkId, DatasetId, Error, PreparedReceipt, Result};
use std::mem::size_of;
use volume::{Snapshot, Store, Transaction, budget::MemoryLease};

mod reuse;

enum SmallInput<'a> {
    Borrowed(&'a [u8]),
    Frozen(&'a Bytes),
    Owned(Vec<u8>, MemoryLease),
}

pub struct EncodedBlob {
    pub(crate) store_id: [u8; 16],
    pub(crate) dataset: DatasetId,
    pub(crate) hash: ChunkId,
    pub(crate) logical: u64,
    pub(crate) chunks: Vec<Chunk>,
    pub(super) backing_bytes: usize,
    pub(super) body_backing: Option<bytes::Bytes>,
    pub(super) deferred: Option<(u64, Context)>,
    pub(super) _verified_view: Option<Snapshot>,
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

    fn finish_encoding(&mut self, store: &Store) -> Result<()> {
        if self.deferred.is_none() && self.backing_bytes == 0 {
            return Ok(());
        }
        if let Some((mut pending, mut codec)) = self.deferred.take() {
            while pending != 0 {
                let index = pending.trailing_zeros() as usize;
                pending &= pending - 1;
                let chunk = &mut self.chunks[index];
                if chunk.payload.is_some() {
                    codec.reserve(store)?;
                }
                chunk.encode_deferred(&mut codec)?;
            }
        }
        if self.backing_bytes != 0
            && !self
                .chunks
                .iter()
                .any(|chunk| matches!(chunk.payload, Some(Payload::SharedRaw(_))))
        {
            self.backing_bytes = 0;
            self.body_backing = None;
        }
        self.resize_payload_memory()
    }

    pub(super) fn resize_payload_memory(&mut self) -> Result<()> {
        // Deferred Zstd output can coexist with the complete input backing until
        // the final raw slice is released.
        let deferred = self.deferred.as_ref().map_or(0, |(mask, _)| {
            self.chunks
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, chunk)| chunk.logical as usize)
                .sum()
        });
        let retained = self.backing_bytes
            + deferred
            + self.chunks.capacity() * size_of::<Chunk>()
            + size_of::<Self>()
            + 512
            + self
                .chunks
                .iter()
                .filter_map(|chunk| chunk.payload.as_ref())
                .map(Payload::owned_capacity)
                .sum::<usize>();
        self._memory.resize(retained)
    }
}
impl NativeBlob {
    pub(crate) fn encode_checkpoint_block(
        &self,
        dataset: DatasetId,
        bytes: Vec<u8>,
        mut memory: MemoryLease,
    ) -> Result<EncodedBlob> {
        let logical = filesystem::BLOCK_BYTES;
        if bytes.len() != logical {
            return Err(Error::InvalidArgument("invalid materialized Files block"));
        }
        memory.resize(bytes.capacity() + size_of::<EncodedBlob>() + size_of::<Chunk>() + 512)?;
        let hash = ChunkId::from_bytes(&bytes);
        Ok(EncodedBlob {
            store_id: self.store().id(),
            dataset,
            hash,
            logical: logical as u64,
            chunks: vec![Chunk {
                hash,
                logical: logical as u32,
                payload: Some(Payload::Owned {
                    codec: ::blob::compression::RAW,
                    bytes,
                }),
                journal: None,
                verified: None,
            }],
            backing_bytes: 0,
            body_backing: None,
            deferred: None,
            _verified_view: None,
            _memory: memory,
        })
    }

    /// Encode trusted small data before acquiring the Store writer. Retained payload remains budget-leased.
    pub fn encode_small(&self, dataset: DatasetId, bytes: &[u8]) -> Result<EncodedBlob> {
        self.encode_small_with_context(dataset, SmallInput::Borrowed(bytes), &mut None)
    }

    pub(crate) fn encode_frozen_small(
        &self,
        dataset: DatasetId,
        bytes: &Bytes,
    ) -> Result<EncodedBlob> {
        self.encode_small_with_context(dataset, SmallInput::Frozen(bytes), &mut None)
    }

    pub(crate) fn encode_owned_small(
        &self,
        dataset: DatasetId,
        body: Vec<u8>,
        memory: MemoryLease,
    ) -> Result<EncodedBlob> {
        self.encode_small_with_context(dataset, SmallInput::Owned(body, memory), &mut None)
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
            encoded.push(self.encode_small_with_context(
                dataset,
                SmallInput::Borrowed(block),
                &mut compressor,
            )?);
        }
        drop(compressor);
        Ok(encoded)
    }
    fn encode_small_with_context(
        &self,
        dataset: DatasetId,
        input: SmallInput<'_>,
        compressor: &mut Option<Context>,
    ) -> Result<EncodedBlob> {
        let logical = match &input {
            SmallInput::Borrowed(bytes) => bytes.len(),
            SmallInput::Frozen(bytes) => bytes.len(),
            SmallInput::Owned(bytes, _) => bytes.len(),
        };
        if logical > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument("atomic native input exceeds 1 MiB"));
        }
        let _active = self.enter()?;
        let (borrowed, mut body_backing, mut backing_bytes, memory) = match input {
            SmallInput::Borrowed(bytes) => (
                bytes,
                None,
                0,
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
            // Frozen bytes own the same Store's existing charge.
            SmallInput::Frozen(body) => (
                &[][..],
                Some(body.clone()),
                0,
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
            SmallInput::Owned(body, mut memory) => {
                let capacity = body.capacity();
                memory.resize(BASE_WORK_BYTES + capacity)?;
                (&[][..], Some(Bytes::from(body)), capacity, memory)
            }
        };
        let bytes = body_backing.as_deref().unwrap_or(borrowed);
        let snapshot = self.inner.store.snapshot()?;
        let mut chunks = Vec::new();
        let mut position = 0;
        chunking::slice(bytes, |raw| {
            let source = match &body_backing {
                Some(body) => {
                    let start = position;
                    position += raw.len();
                    RawInput::Frozen(body, start..position)
                }
                None => RawInput::Borrowed(raw),
            };
            chunks.push(Chunk::encode_input(
                &snapshot,
                dataset,
                source,
                compressor,
                &self.inner.store,
            )?);
            Ok(())
        })?;
        drop(snapshot);
        let hash = match chunks.as_slice() {
            [chunk] if chunk.logical as usize == logical => chunk.hash,
            _ => ChunkId::from_bytes(bytes),
        };
        if body_backing.is_some()
            && !chunks
                .iter()
                .any(|chunk| matches!(chunk.payload, Some(Payload::SharedRaw(_))))
        {
            body_backing = None;
            backing_bytes = 0;
        }
        let mut encoded = EncodedBlob {
            store_id: self.inner.store.id(),
            dataset,
            hash,
            logical: logical as u64,
            chunks,
            backing_bytes,
            body_backing,
            deferred: None,
            _verified_view: None,
            _memory: memory,
        };
        encoded.resize_payload_memory()?;
        Ok(encoded)
    }
    pub(crate) fn refresh_encoded(&self, encoded: &mut [EncodedBlob]) -> Result<()> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        for blob in encoded {
            self.refresh_blob(blob, &snapshot)?;
        }
        Ok(())
    }

    /// Verify reusable bytes before encoding deferred frames. Keep their view through ACK.
    pub(crate) fn refresh_journal_encoded(&self, blob: &mut EncodedBlob) -> Result<()> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        self.refresh_blob(blob, &snapshot)?;
        blob.finish_encoding(&self.inner.store)?;
        if blob.chunks.iter().any(|chunk| chunk.verified.is_some()) {
            blob._verified_view = Some(snapshot);
        }
        Ok(())
    }

    fn refresh_blob(&self, blob: &mut EncodedBlob, snapshot: &Snapshot) -> Result<()> {
        if blob.store_id != self.inner.store.id() {
            return Err(Error::InvalidArgument(
                "encoded data belongs to another pool",
            ));
        }
        let count = blob.chunks.len();
        // Fixed keys, sorted views, and decoded locators stay charged until verification ends.
        if (2..=volume::tree::MAX_INLINE_LOOKUPS).contains(&count)
            && let Ok(_memory) = self.inner.store.reserve_memory(count * 256 + 1024)
        {
            match super::read::lookup_batch(snapshot, blob.dataset, &blob.chunks) {
                Ok(locations) => {
                    return reuse::refresh_located(
                        &self.inner.store,
                        snapshot,
                        &mut blob.chunks,
                        &locations,
                    );
                }
                Err(Error::ResourceExhausted(_)) => {}
                Err(error) => return Err(error),
            }
        }
        for chunk in &mut blob.chunks {
            let location = super::read::lookup(snapshot, blob.dataset, chunk.hash)?;
            refresh_chunk(snapshot, chunk, location)?;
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
        self.prepare_named_encoded_in(tx, encoded, None)
    }

    pub(crate) fn check_named_operation(
        tx: &mut Transaction<'_>,
        dataset: model::DatasetId,
        operation: model::OperationId,
    ) -> Result<()> {
        if tx.get(&keys::stage(dataset, operation))?.is_some()
            || tx
                .get(&keys::shared_manifest(dataset, operation.into()))?
                .is_some()
            || tx
                .get(&super::gc::retired_key(dataset, operation))?
                .is_some()
        {
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_named_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch_in(tx, encoded, names, false, None)
    }

    pub(crate) fn prepare_files_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: &[model::OperationId],
        proofs: Option<&super::ProjectionProofs<'_>>,
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch_in(tx, encoded, Some(names), true, proofs)
    }

    fn prepare_encoded_batch_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
        reuse_canonical: bool,
        proofs: Option<&super::ProjectionProofs<'_>>,
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        let proofs = proofs.filter(|proofs| proofs.belongs_to(self.store()));
        let _memory = self.inner.store.reserve_memory(256 * 1024)?;
        if tx.id() != self.inner.store.id() || encoded.iter().any(|blob| blob.store_id != tx.id()) {
            return Err(Error::InvalidArgument(
                "encoded data and transaction belong to different native pools",
            ));
        }
        let materializes_payload = encoded
            .iter()
            .any(|blob| blob.chunks.iter().any(|chunk| chunk.payload.is_some()));
        if encoded.is_empty()
            || encoded.len() > MAX_ATOMIC_BLOBS
            || ((names.is_none() || materializes_payload)
                && encoded
                    .iter()
                    .try_fold(0u64, |sum, blob| sum.checked_add(blob.logical))
                    .is_none_or(|sum| sum > MAX_ATOMIC_BYTES as u64))
            || encoded.iter().map(|blob| blob.chunks.len()).sum::<usize>()
                > super::MAX_ATOMIC_CHUNKS
        {
            return Err(Error::ResourceExhausted(
                "native atomic Blob batch exceeds limits".into(),
            ));
        }
        let mut next = if names.is_none() {
            super::identity::counter(tx)?
        } else {
            0
        };
        let mut operations = Vec::with_capacity(encoded.len());
        if let Some(names) = names {
            if names.len() != encoded.len() {
                return Err(Error::InvalidArgument("named receipt count differs"));
            }
            for (blob, &operation) in encoded.iter().zip(names) {
                if operations.contains(&operation) {
                    return Err(Error::Corruption(
                        "journal Blob operation identity is occupied".into(),
                    ));
                }
                Self::check_named_operation(tx, blob.dataset, operation)?;
                operations.push(operation);
            }
        } else {
            for blob in encoded {
                operations.push(super::identity::choose(tx, blob.dataset, &mut next)?);
            }
        }
        let sources: Vec<_> = encoded
            .iter()
            .map(|blob| (blob.dataset, blob.chunks.as_slice()))
            .collect();
        let plan = if names.is_some() {
            super::batch::plan_projection(tx, &sources, self.store(), reuse_canonical, proofs)?
        } else {
            super::batch::plan(tx, &sources)?.ready()?
        };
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
                shared: None,
            };
            tx.put(&keys::stage(blob.dataset, operation), &stage.encode())?;
            receipts.push(stage.receipt(blob.dataset, operation)?);
        }
        if names.is_none() {
            tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        }
        Ok(receipts)
    }
}

fn refresh_chunk(
    snapshot: &volume::Snapshot,
    chunk: &mut Chunk,
    location: Option<super::format::Locator>,
) -> Result<()> {
    match location {
        Some(location) if chunk.verified != Some(location) => chunk.verify(snapshot, location),
        None if chunk.verified.is_some() => Err(Error::Conflict(
            "verified native chunk was retired; prepare again".into(),
        )),
        _ => Ok(()),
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
    fn owned_small_keeps_only_verified_raw_slices_and_the_original_body_lease() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(directory.path().join("pool"), 64 << 20)?,
            volume::Limits {
                cache_bytes: 0,
                ..Default::default()
            },
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(9);
        let baseline = store.budget_stats().used_bytes;
        let mut body = Vec::with_capacity(MAX_SMALL_BYTES + 1);
        body.resize(MAX_SMALL_BYTES, 0);
        blake3::Hasher::new()
            .update(b"owned raw upload")
            .finalize_xof()
            .fill(&mut body);
        let borrowed = blob.encode_small(dataset, &body)?;
        let pointer = body.as_ptr();
        let input_charge = body.capacity();
        let owned = blob.encode_owned_small(dataset, body, store.reserve_memory(input_charge)?)?;
        assert_eq!(owned.hash, borrowed.hash);
        assert_eq!(owned.chunks.len(), borrowed.chunks.len());
        assert_eq!(owned.backing_bytes, input_charge);
        let mut frames = owned.payload_frames();
        let raw = frames.next().unwrap();
        assert_eq!((raw.as_ptr(), raw.len()), (pointer, MAX_SMALL_BYTES));
        assert!(frames.next().is_none());
        let mut at = 0;
        for (owned, borrowed) in owned.chunks.iter().zip(&borrowed.chunks) {
            let end = at + owned.logical as usize;
            let Some(Payload::SharedRaw(slice)) = &owned.payload else {
                panic!("incompressible chunk should keep its original bytes");
            };
            assert_eq!(owned.hash, borrowed.hash);
            assert_eq!(owned.hash, ChunkId::from_bytes(slice));
            assert_eq!(slice.as_ptr(), raw[at..end].as_ptr());
            assert_eq!(
                slice.as_ref(),
                borrowed.payload.as_ref().unwrap().as_slice()
            );
            at = end;
        }
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + owned._memory.bytes()
        );

        let body = raw.to_vec();
        let pointer = body.as_ptr();
        let reservation = store.reserve_memory(body.capacity())?;
        let buffered = contracts::puts::VerifiedBufferedPut::new(
            body,
            MAX_SMALL_BYTES,
            Box::new(reservation),
        )?;
        let frozen = buffered.into_bytes();
        for _ in 0..2 {
            let encoded = blob.encode_frozen_small(dataset, &frozen)?;
            assert_eq!(encoded.hash, owned.hash);
            assert_eq!(encoded.backing_bytes, 0);
            let frame = encoded.payload_frames().next().unwrap();
            assert_eq!((frame.as_ptr(), frame.len()), (pointer, MAX_SMALL_BYTES));
            assert_eq!(
                store.budget_stats().used_bytes,
                baseline
                    + borrowed._memory.bytes()
                    + owned._memory.bytes()
                    + encoded._memory.bytes()
                    + MAX_SMALL_BYTES
            );
        }
        let loan = frozen.slice(..1);
        drop(frozen);
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + owned._memory.bytes() + MAX_SMALL_BYTES
        );
        drop(loan);
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + owned._memory.bytes()
        );

        let mut tx = store.begin_write()?;
        blob.prepare_encoded_in(&mut tx, &owned)?;
        tx.commit()?;
        let again = raw.to_vec();
        let raw_body_reused =
            blob.encode_owned_small(dataset, again, store.reserve_memory(MAX_SMALL_BYTES)?)?;
        assert_eq!(raw_body_reused.hash, owned.hash);
        assert!(
            raw_body_reused
                .chunks
                .iter()
                .all(|chunk| chunk.payload.is_none() && chunk.verified.is_some())
        );
        assert!(raw_body_reused.body_backing.is_none());
        let compressed = blob.encode_owned_small(
            dataset,
            vec![7; MAX_SMALL_BYTES],
            store.reserve_memory(MAX_SMALL_BYTES)?,
        )?;
        assert!(compressed.body_backing.is_none());
        assert!(
            compressed
                .payload_frames()
                .map(|bytes| bytes.len())
                .sum::<usize>()
                < MAX_SMALL_BYTES
        );
        Ok(())
    }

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
                assert_eq!(a.codec(), b.codec());
                assert_eq!(
                    a.as_slice(),
                    b.as_slice(),
                    "shared context emits independent identical frames"
                );
            }
        }
        assert!(
            shared[0]
                .chunks
                .iter()
                .any(|chunk| chunk.payload.as_ref().unwrap().codec() == ::blob::compression::RAW)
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

    #[test]
    fn batched_refresh_reuses_matches_and_rejects_different_payload_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(dir.path().join("pool"), 64 << 20)?,
            volume::Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(9);
        let mut bytes = vec![0; 512 * 1024];
        blake3::Hasher::new()
            .update(b"fixed batch lookup fixture")
            .finalize_xof()
            .fill(&mut bytes);
        let writing = blob.encode_small(dataset, &bytes)?;
        let mut hits = blob.encode_small(dataset, &bytes)?;
        let mut mismatch = blob.encode_small(dataset, &bytes)?;
        assert!(hits.chunks.len() > 1);
        mismatch.chunks[0]
            .payload
            .as_mut()
            .unwrap()
            .owned_bytes_mut()[0] ^= 1;
        let mut tx = store.begin_write()?;
        blob.prepare_encoded_in(&mut tx, &writing)?;
        tx.commit()?;

        blob.refresh_encoded(std::slice::from_mut(&mut hits))?;
        assert!(
            hits.chunks
                .iter()
                .all(|chunk| chunk.verified.is_some() && chunk.payload.is_none())
        );
        assert!(matches!(
            blob.refresh_encoded(std::slice::from_mut(&mut mismatch)),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
