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
use volume::{Snapshot, Transaction, budget::MemoryLease};

mod reuse;

enum SmallInput<'a> {
    Borrowed(&'a [u8]),
    Frozen(&'a Bytes),
}

pub struct EncodedBlob {
    pub(crate) store_id: [u8; 16],
    pub(crate) dataset: DatasetId,
    pub(crate) hash: ChunkId,
    pub(crate) logical: u64,
    pub(crate) chunks: Vec<Chunk>,
    pub(super) body_backing: Option<bytes::Bytes>,
    pub(super) _verified_view: Option<Snapshot>,
    pub(super) _journal_reuse: Option<super::JournalReuseGuard>,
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
    pub(crate) fn has_verified_reuse(&self) -> bool {
        self.chunks.iter().any(|chunk| chunk.verified.is_some())
    }

    pub(super) fn resize_payload_memory(&mut self) -> Result<()> {
        let retained = self.chunks.capacity() * size_of::<Chunk>()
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
            body_backing: None,
            _verified_view: None,
            _journal_reuse: None,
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
        };
        if logical > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument("atomic native input exceeds 1 MiB"));
        }
        let _active = self.enter()?;
        let (borrowed, mut body_backing, memory) = match input {
            SmallInput::Borrowed(bytes) => (
                bytes,
                None,
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
            // Frozen bytes own the same Store's existing charge.
            SmallInput::Frozen(body) => (
                &[][..],
                Some(body.clone()),
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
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
        }
        let mut encoded = EncodedBlob {
            store_id: self.inner.store.id(),
            dataset,
            hash,
            logical: logical as u64,
            chunks,
            body_backing,
            _verified_view: None,
            _journal_reuse: None,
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

    /// Verify reusable bytes and keep their snapshot pinned through ACK.
    pub(crate) fn refresh_journal_encoded(&self, blob: &mut EncodedBlob) -> Result<()> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        self.refresh_blob(blob, &snapshot)?;
        if blob.body_backing.is_some()
            && !blob
                .chunks
                .iter()
                .any(|chunk| matches!(chunk.payload, Some(Payload::SharedRaw(_))))
        {
            blob.body_backing = None;
        }
        blob.resize_payload_memory()?;
        if blob.chunks.iter().any(|chunk| chunk.verified.is_some()) {
            blob._verified_view = Some(snapshot);
            blob._journal_reuse = Some(self.enter_journal_reuse());
        }
        Ok(())
    }

    /// Re-verify that every deduplicated chunk index referenced by `blob` still exists in the
    /// current published root before emitting `Frame::Reused` into a shared approval lane.
    pub(crate) fn verify_reused_indices(&self, blob: &EncodedBlob) -> Result<()> {
        if !blob.has_verified_reuse() {
            return Ok(());
        }
        let snapshot = self.inner.store.snapshot()?;
        for chunk in &blob.chunks {
            if chunk.verified.is_some()
                && snapshot
                    .get(&keys::index(blob.dataset, chunk.hash))?
                    .is_none()
            {
                return Err(Error::Conflict(
                    "verified native chunk was retired; encode again after GC".into(),
                ));
            }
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
        self.prepare_encoded_batch_in(tx, encoded, names, false)
    }

    pub(crate) fn prepare_files_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: &[model::OperationId],
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch_in(tx, encoded, Some(names), true)
    }

    fn prepare_encoded_batch_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
        reuse_canonical: bool,
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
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
            super::batch::plan_projection(tx, &sources, self.store(), reuse_canonical)?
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
    fn frozen_small_shared_context_and_batched_refresh_preserve_leases_and_reject_corrupt_bytes()
    -> Result<()> {
        // 1. Compressibility screening skips uniform noise and keeps text/repeated words.
        let mut noise = vec![0; 64 * 1024];
        blake3::Hasher::new()
            .update(b"native compression probe")
            .finalize_xof()
            .fill(&mut noise);
        assert!(!super::super::compressibility::should_try(&noise));
        assert!(super::super::compressibility::should_try(
            &b"level=info status=200 request_id=abc123\n".repeat(2048)
        ));
        assert!(super::super::compressibility::should_try(
            &noise[..256].repeat(256)
        ));
        assert!(super::super::compressibility::should_try(b"small payload"));

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool.img");
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(&path, 64 << 20)?,
            volume::Limits {
                cache_bytes: 0,
                ..Default::default()
            },
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(9);

        // 2. Frozen small uploads retain verified SharedRaw slices & body lease, then reuse hits.
        let baseline = store.budget_stats().used_bytes;
        let mut body = vec![0; MAX_SMALL_BYTES];
        blake3::Hasher::new()
            .update(b"owned raw upload")
            .finalize_xof()
            .fill(&mut body);
        let borrowed = blob.encode_small(dataset, &body)?;
        let reservation = store.reserve_memory(body.capacity())?;
        let frozen = contracts::puts::VerifiedBufferedPut::new(
            body.clone(),
            MAX_SMALL_BYTES,
            Box::new(reservation),
        )?
        .into_bytes();
        let frozen_ptr = frozen.as_ptr();
        assert_ne!(frozen_ptr, body.as_ptr());
        {
            let encoded = blob.encode_frozen_small(dataset, &frozen)?;
            assert_eq!(encoded.hash, borrowed.hash);
            let mut frames = encoded.payload_frames();
            let raw = frames.next().unwrap();
            assert_eq!((raw.as_ptr(), raw.len()), (frozen_ptr, MAX_SMALL_BYTES));
            assert!(frames.next().is_none());
            let mut at = 0;
            for (fc, bc) in encoded.chunks.iter().zip(&borrowed.chunks) {
                let end = at + fc.logical as usize;
                let Some(Payload::SharedRaw(slice)) = &fc.payload else {
                    panic!("incompressible chunk should keep SharedRaw");
                };
                assert_eq!(fc.hash, bc.hash);
                assert_eq!(slice.as_ptr(), raw[at..end].as_ptr());
                at = end;
            }
            assert_eq!(
                store.budget_stats().used_bytes,
                baseline + borrowed._memory.bytes() + encoded._memory.bytes() + MAX_SMALL_BYTES
            );
        }
        let loan = frozen.slice(..1);
        drop(frozen);
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + MAX_SMALL_BYTES
        );
        drop(loan);
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes()
        );

        let mut hits = blob.encode_small(dataset, &body)?;
        let mut mismatch = blob.encode_small(dataset, &body)?;
        mismatch.chunks[0]
            .payload
            .as_mut()
            .unwrap()
            .owned_bytes_mut()[0] ^= 1;
        let mut tx = store.begin_write()?;
        blob.prepare_encoded_in(&mut tx, &borrowed)?;
        tx.commit()?;
        drop(borrowed);

        // Frozen reuse + batched refresh hit vs mutated-byte Corruption detection.
        let reused = blob.encode_frozen_small(dataset, &Bytes::from(body))?;
        assert!(
            reused
                .chunks
                .iter()
                .all(|c| c.payload.is_none() && c.verified.is_some())
        );
        assert!(reused.body_backing.is_none());
        let compressed =
            blob.encode_frozen_small(dataset, &Bytes::from(vec![7; MAX_SMALL_BYTES]))?;
        assert!(compressed.body_backing.is_none());
        assert!(compressed.payload_frames().map(|b| b.len()).sum::<usize>() < MAX_SMALL_BYTES);
        drop((reused, compressed));

        blob.refresh_encoded(std::slice::from_mut(&mut hits))?;
        assert!(
            hits.chunks
                .iter()
                .all(|c| c.verified.is_some() && c.payload.is_none())
        );
        assert!(matches!(
            blob.refresh_encoded(std::slice::from_mut(&mut mismatch)),
            Err(Error::Corruption(_))
        ));
        drop((hits, mismatch));

        // 3. Request-local shared context emits identical frames, rejects invalid batches before
        //    codec creation, and cleans up all leases on disk corruption.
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
            assert_eq!((a.hash, a.logical), (b.hash, b.logical));
            for (ac, bc) in a.chunks.iter().zip(&b.chunks) {
                let (ap, bp) = (ac.payload.as_ref().unwrap(), bc.payload.as_ref().unwrap());
                assert_eq!((ap.codec(), ap.as_slice()), (bp.codec(), bp.as_slice()));
            }
        }
        drop(independent);
        first.fill(0);
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + shared.iter().map(|b| b._memory.bytes()).sum::<usize>()
        );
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
        assert_eq!(super::super::encoded::created_contexts(), count);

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
