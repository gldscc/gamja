use super::{
    BASE_WORK_BYTES, MAX_ATOMIC_BLOBS, MAX_ATOMIC_BYTES, MAX_SMALL_BYTES, NativeBlob,
    batch::{materialize_and_store_extents, release_extents, write_manifest},
    encoded::{Chunk, Context, Payload, RawInput},
    format::{Stage, StageKind},
    keys, slice_bytes,
};
use bytes::Bytes;
use contracts::slab::{ContentId, ExtentPtr};
use model::{ChunkId, DatasetId, Error, PreparedReceipt, Result};
use std::mem::size_of;
use volume::{Snapshot, Transaction, budget::MemoryLease};

#[cfg(test)]
mod tests;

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

    /// Reclaim the owned raw block buffer and its memory lease after staging a checkpoint block.
    pub(crate) fn reclaim_checkpoint_block(mut self) -> Option<(Vec<u8>, MemoryLease)> {
        if self.chunks.len() == 1
            && let Some(Payload::Owned { bytes, .. }) = self.chunks[0].payload.take()
        {
            return Some((bytes, self._memory));
        }
        None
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
            return Err(Error::InvalidArgument(
                "invalid materialized Files block".into(),
            ));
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
                    codec: crate::blob::compression::RAW,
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
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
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
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
        }
        let _active = self.enter()?;
        let (borrowed, mut body_backing, memory) = match input {
            SmallInput::Borrowed(bytes) => (
                bytes,
                None,
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
            SmallInput::Frozen(body) => (
                &[][..],
                Some(body.clone()),
                self.inner.store.reserve_memory(BASE_WORK_BYTES)?,
            ),
        };
        let bytes = body_backing.as_deref().unwrap_or(borrowed);
        let fabric = self.inner.fabric.as_deref();
        let mut chunks = Vec::new();
        let mut position = 0;
        slice_bytes(bytes, |raw| {
            let source = match &body_backing {
                Some(body) => {
                    let start = position;
                    position += raw.len();
                    RawInput::Frozen(body, start..position)
                }
                None => RawInput::Borrowed(raw),
            };
            chunks.push(Chunk::encode_input(
                fabric,
                source,
                compressor,
                &self.inner.store,
            )?);
            Ok(())
        })?;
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
        for blob in encoded {
            self.refresh_blob(blob)?;
        }
        Ok(())
    }

    /// Verify reusable bytes and keep their snapshot pinned through ACK.
    pub(crate) fn refresh_journal_encoded(&self, blob: &mut EncodedBlob) -> Result<()> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        self.refresh_blob(blob)?;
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

    /// Re-verify that every deduplicated chunk index referenced by `blob` still exists in CAS
    /// before emitting `Frame::Reused` into a shared approval lane.
    pub(crate) fn verify_reused_indices(&self, blob: &EncodedBlob) -> Result<()> {
        if !blob.has_verified_reuse() {
            return Ok(());
        }
        for chunk in &blob.chunks {
            if chunk.verified.is_some()
                && self
                    .inner
                    .fabric
                    .as_ref()
                    .and_then(|f| f.cas_index().lookup_live_ptr(ContentId(chunk.hash.0)))
                    .is_none()
            {
                return Err(super::gc::ChunkRetired::EncodeAgain.into());
            }
        }
        Ok(())
    }

    fn refresh_blob(&self, blob: &mut EncodedBlob) -> Result<()> {
        if blob.store_id != self.inner.store.id() {
            return Err(Error::InvalidArgument(
                "encoded data belongs to another pool".into(),
            ));
        }
        let _ = self.inner.store.snapshot()?.get(&keys::schema())?;
        for chunk in &mut blob.chunks {
            let live_ptr = self
                .inner
                .fabric
                .as_ref()
                .and_then(|f| f.cas_index().lookup_live_ptr(ContentId(chunk.hash.0)));
            refresh_chunk(self.inner.slab.as_ref(), chunk, live_ptr)?;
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

    /// Store all encoded payload chunks on `SlabFabric`, then write compact Manifest/Stage rows.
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
        self.prepare_encoded_batch_in(tx, encoded, names)
    }

    pub(crate) fn prepare_files_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: &[model::OperationId],
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch_in(tx, encoded, Some(names))
    }

    fn prepare_encoded_batch_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        let _memory = self.inner.store.reserve_memory(256 * 1024)?;
        if tx.id() != self.inner.store.id() || encoded.iter().any(|blob| blob.store_id != tx.id()) {
            return Err(Error::InvalidArgument(
                "encoded data and transaction belong to different native pools".into(),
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
                return Err(Error::InvalidArgument("named receipt count differs".into()));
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
        let sources: Vec<_> = encoded.iter().map(|blob| blob.chunks.as_slice()).collect();
        let stored_ptrs =
            materialize_and_store_extents(tx, self.store(), self.inner.slab.as_ref(), &sources)?;
        let write_result = (|| -> Result<Vec<PreparedReceipt>> {
            let mut receipts = Vec::with_capacity(encoded.len());
            for ((blob, operation), ptrs) in encoded.iter().zip(operations).zip(&stored_ptrs) {
                write_manifest(tx, blob.dataset, operation, 0, ptrs)?;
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
        })();
        if write_result.is_err() {
            for ptrs in &stored_ptrs {
                release_extents(self.inner.slab.as_ref(), ptrs);
            }
        }
        write_result
    }
}

fn refresh_chunk(
    slab: &dyn contracts::slab::SlabPort,
    chunk: &mut Chunk,
    live_ptr: Option<ExtentPtr>,
) -> Result<()> {
    match live_ptr {
        Some(ptr) => {
            if ptr.raw_len != chunk.logical {
                return Err(Error::corruption(
                    "concurrent native deduplication candidate differs",
                ));
            }
            if let Some(payload) = &chunk.payload {
                let raw = Chunk::decode_raw_owned(
                    payload.codec(),
                    payload.as_slice(),
                    chunk.logical as usize,
                )?;
                let expected = slab.get_extent(&ptr)?;
                if raw.as_slice() != expected.as_ref() {
                    return Err(Error::corruption(
                        "hash collision on concurrent native insertion",
                    ));
                }
            }
            if chunk.verified != Some(ptr) {
                chunk.mark_verified(ptr);
            }
            Ok(())
        }
        None if chunk.verified.is_some() => Err(super::gc::ChunkRetired::PrepareAgain.into()),
        None => Ok(()),
    }
}
