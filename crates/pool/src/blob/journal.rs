//! Bounded journal form of an already encoded native chunk plan.
use super::compression;
use super::{
    EncodedBlob, NativeBlob,
    encoded::{Chunk, JournalFrame, Payload},
};
use contracts::slab::{ContentId, EXTENT_PTR_DELTA_BYTES, SlabPort};
use model::{ChunkId, DatasetId, Error, PreparedReceipt, Result, cdc};
use std::{io::Write, ops::Range};
use volume::budget::WriteCost;

const DEDUP: u8 = 255;
pub(crate) const FRAME_BYTES: usize = 1 + 4 + 4 + 32 + 32;
pub(crate) const MAX_FRAMES: usize = super::MAX_SMALL_BYTES.div_ceil(cdc::MIN_BYTES);

/// Charge for checking the name of an approval with no surviving Blob receipt.
pub(crate) fn checkpoint_operation_identity_cost(receipt: &PreparedReceipt) -> WriteCost {
    use super::{gc::retired_key, keys};
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    WriteCost {
        operations: 3,
        bytes: keys::stage(dataset, operation).len()
            + keys::shared_manifest(dataset, operation.into()).len()
            + retired_key(dataset, operation).len(),
    }
}

/// Cost of checkpointing a journal projection into compact Manifest + Stage KV rows.
pub(crate) fn checkpoint_cost(receipt: &PreparedReceipt, frames: &[Frame]) -> WriteCost {
    use super::{
        format::{MAX_BLOCK_CHUNKS, Stage},
        keys,
    };
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    let stage = keys::stage(dataset, operation).len();
    let mut cost = checkpoint_operation_identity_cost(receipt)
        + WriteCost {
            operations: 1,
            bytes: stage + Stage::ENCODED_BYTES,
        };
    for block in frames.chunks(MAX_BLOCK_CHUNKS) {
        cost = cost
            + WriteCost {
                operations: 1,
                bytes: keys::MANIFEST_KEY_BYTES + 10 + block.len() * (2 + EXTENT_PTR_DELTA_BYTES),
            };
    }
    cost
}

pub(crate) fn checkpoint_counter_cost(_dataset: DatasetId) -> WriteCost {
    WriteCost::default()
}

#[derive(Clone, Copy)]
pub(crate) struct Frame {
    codec: u8,
    logical: u32,
    stored: u32,
    hash: ChunkId,
    checksum: ChunkId,
}

impl Frame {
    pub(crate) fn raw(hash: ChunkId, bytes: u32) -> Self {
        Self {
            codec: compression::RAW,
            logical: bytes,
            stored: bytes,
            hash,
            checksum: hash,
        }
    }
    pub(crate) fn encode_specs(blob: &EncodedBlob, out: &mut Vec<u8>) -> Result<()> {
        for chunk in &blob.chunks {
            let (codec, stored, checksum) = match &chunk.payload {
                None => (DEDUP, 0, ChunkId([0; 32])),
                Some(payload) if payload.codec() == compression::RAW => {
                    (payload.codec(), chunk.logical, chunk.hash)
                }
                Some(payload) => (
                    payload.codec(),
                    model::binary::checked_u32_len(
                        payload.as_slice().len(),
                        "blob_journal_frame_stored_bytes",
                    )?,
                    ChunkId::from_bytes(payload.as_slice()),
                ),
            };
            out.push(codec);
            out.extend(chunk.logical.to_be_bytes());
            out.extend(stored.to_be_bytes());
            out.extend(chunk.hash.0);
            out.extend(checksum.0);
        }
        Ok(())
    }

    pub(crate) fn decode(bytes: &[u8; FRAME_BYTES]) -> Result<Self> {
        let frame = Self {
            codec: bytes[0],
            logical: model::binary::read_u32_be(&bytes[1..5])?,
            stored: model::binary::read_u32_be(&bytes[5..9])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&bytes[9..41])?),
            checksum: ChunkId(model::binary::read_bytes::<32>(&bytes[41..73])?),
        };
        if frame.logical == 0
            || frame.logical as usize > cdc::MAX_BYTES
            || !match frame.codec {
                compression::RAW => frame.stored == frame.logical && frame.checksum == frame.hash,
                compression::ZSTD => frame.stored > 0 && frame.stored < frame.logical,
                DEDUP => frame.stored == 0 && frame.checksum == ChunkId([0; 32]),
                _ => false,
            }
        {
            return Err(Error::corruption("invalid encoded Native S3 journal frame"));
        }
        Ok(frame)
    }

    pub(crate) fn logical(self) -> u64 {
        u64::from(self.logical)
    }
    pub(crate) fn stored(self) -> u64 {
        u64::from(self.stored)
    }

    pub(crate) fn is_raw(self) -> bool {
        self.codec == compression::RAW
    }

    pub(crate) fn fetch(
        self,
        offset: u64,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut bytes = vec![0; self.stored as usize];
        read(offset, &mut bytes)?;
        if ChunkId::from_bytes(&bytes) != self.checksum {
            return Err(Error::corruption(
                "encoded Native S3 journal frame digest differs",
            ));
        }
        Ok(bytes)
    }

    fn existing_bytes(self, blob: &NativeBlob) -> Result<bytes::Bytes> {
        let fabric = blob
            .fabric()
            .ok_or_else(|| Error::corruption("approved deduplication frame lacks SlabFabric"))?;
        let ptr = fabric
            .cas_index()
            .lookup_live_ptr(ContentId(self.hash.0))
            .filter(|ptr| ptr.raw_len == self.logical)
            .ok_or_else(|| Error::corruption("approved deduplication frame lost its source"))?;
        fabric.get_extent(&ptr)
    }
}

pub(crate) fn visit_range(
    receipt: &PreparedReceipt,
    specs: &[Frame],
    range: Range<u64>,
    mut visit: impl FnMut(Frame, u64, Range<usize>) -> Result<()>,
) -> Result<()> {
    let Range { start: offset, end } = range;
    if end > receipt.logical_bytes {
        return Err(Error::InvalidArgument(
            "range exceeds Native S3 object".into(),
        ));
    }
    let mut position = 0;
    let mut at = 0;
    for &frame in specs {
        let next = position + frame.logical();
        if next > offset && position < end {
            let start = offset.saturating_sub(position) as usize;
            let stop = (end.min(next) - position) as usize;
            visit(frame, at, start..stop)?;
        }
        position = next;
        at += frame.stored();
        if position >= end {
            break;
        }
    }
    Ok(())
}

impl EncodedBlob {
    pub(crate) fn payload_frames(&self) -> impl Iterator<Item = &[u8]> + Clone {
        let mut chunks = self.chunks.iter().peekable();
        let mut position = 0;
        std::iter::from_fn(move || {
            loop {
                let chunk = chunks.next()?;
                let start = position;
                position += chunk.logical as usize;
                match &chunk.payload {
                    None => {}
                    Some(Payload::SharedRaw(_)) => {
                        while let Some(next) = chunks.peek() {
                            if !matches!(next.payload, Some(Payload::SharedRaw(_))) {
                                break;
                            }
                            position += next.logical as usize;
                            let _ = chunks.next();
                        }
                        return self
                            .body_backing
                            .as_deref()
                            .and_then(|backing| backing.get(start..position));
                    }
                    Some(payload) => return Some(payload.as_slice()),
                }
            }
        })
    }
}

impl NativeBlob {
    /// Resolve frame addresses. Deduplication is checked against the root used for projection.
    pub(crate) fn restore_encoded(
        &self,
        receipt: &PreparedReceipt,
        specs: &[Frame],
        mut fetch: impl FnMut(u64, &mut [u8]) -> Result<()>,
        direct: Option<&dyn Fn(u64, usize) -> Result<volume::Address>>,
    ) -> Result<EncodedBlob> {
        let _active = self.enter()?;
        let stored = if direct.is_none() {
            specs.iter().map(|f| f.stored()).sum::<u64>() as usize
        } else {
            0
        };
        let mut memory = self
            .store()
            .reserve_memory(stored + specs.len() * size_of::<Chunk>() + 512)?;
        let mut at = 0;
        let mut chunks = Vec::with_capacity(specs.len());
        for frame in specs {
            let mut chunk = Chunk {
                hash: frame.hash,
                sketch: cdc::SuperFeatureSketch::ZERO,
                logical: frame.logical,
                payload: None,
                journal: None,
                verified: None,
                staged: None,
            };
            if frame.codec != DEDUP {
                if let Some(direct) = direct {
                    let address = direct(at, frame.stored as usize)?;
                    chunk.journal = Some(JournalFrame {
                        address,
                        codec: frame.codec,
                        stored: frame.stored,
                        checksum: frame.checksum,
                    });
                } else {
                    let fetched = frame.fetch(at, &mut fetch)?;
                    let raw = if frame.is_raw() {
                        fetched
                    } else {
                        let decoded =
                            Chunk::decode_raw_owned(frame.codec, &fetched, frame.logical as usize)?;
                        if ChunkId::from_bytes(&decoded) != frame.hash {
                            return Err(Error::corruption(
                                "decoded restored journal frame differs",
                            ));
                        }
                        decoded
                    };
                    chunk.payload = Some(Payload::Owned(raw));
                }
            }
            at += frame.stored();
            chunks.push(chunk);
        }
        memory.resize(
            chunks
                .iter()
                .filter_map(|chunk| chunk.payload.as_ref())
                .map(Payload::owned_capacity)
                .sum::<usize>()
                + chunks.capacity() * size_of::<Chunk>()
                + 512,
        )?;
        Ok(EncodedBlob {
            store_id: self.store().id(),
            dataset: receipt.dataset_id,
            hash: receipt.content_hash,
            logical: receipt.logical_bytes,
            chunks,
            body_backing: None,
            _verified_view: None,
            _journal_reuse: None,
            _memory: memory,
        })
    }

    pub(crate) fn read_journal(
        &self,
        receipt: &PreparedReceipt,
        specs: &[Frame],
        range: Range<u64>,
        mut fetch: impl FnMut(u64, &mut [u8]) -> Result<()>,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mut decoder = compression::Decoder::new();
        visit_range(receipt, specs, range, |frame, at, slice| {
            let encoded;
            let raw;
            let bytes = if frame.codec == DEDUP {
                raw = frame.existing_bytes(self)?;
                raw.as_ref()
            } else {
                encoded = frame.fetch(at, &mut fetch)?;
                let bytes = decoder.decode(frame.codec, &encoded, frame.logical as usize)?;
                if !frame.is_raw() && ChunkId::from_bytes(bytes) != frame.hash {
                    return Err(Error::corruption(
                        "decoded Native S3 journal chunk digest differs",
                    ));
                }
                bytes
            };
            output.write_all(&bytes[slice])?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::BlobPort;
    use std::sync::Arc;
    use volume::{Limits, Store, device::Group, journal::Shard};

    #[test]
    fn checkpoint_cost_matches_identity_probe_and_new_direct_singleton() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let journal = Shard::create_segmented(&dir.path().join("journal"), store.clone(), 5)?;
        let payload = [7; 64 * 1024];
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(3),
            operation_id: model::OperationId(1),
            content_hash: ChunkId::from_bytes(&payload),
            logical_bytes: payload.len() as u64,
        };
        let approved = journal.append(&payload)?.publish(b"singleton")?;
        let frame = [Frame::raw(
            receipt.content_hash,
            model::binary::checked_u32_len(payload.len(), "blob journal payload")?,
        )];
        let direct = |offset, bytes| journal.segment_address(approved.extent(), offset, bytes);
        let encoded =
            blob.restore_encoded(&receipt, &frame, |_, _| unreachable!(), Some(&direct))?;

        let mut tx = store.begin_write()?;
        NativeBlob::check_named_operation(&mut tx, receipt.dataset_id, receipt.operation_id)?;
        let probe = checkpoint_operation_identity_cost(&receipt);
        assert_eq!(tx.write_cost(), probe);
        assert_eq!(
            probe,
            WriteCost {
                operations: 3,
                bytes: 124
            }
        );
        let expected =
            checkpoint_cost(&receipt, &frame) + checkpoint_counter_cost(receipt.dataset_id);
        let receipts =
            blob.prepare_named_encoded_in(&mut tx, &[&encoded], Some(&[receipt.operation_id]))?;
        assert_eq!(receipts.as_slice(), std::slice::from_ref(&receipt));
        assert!(tx.write_cost().operations <= probe.operations + expected.operations);
        assert!(tx.write_cost().bytes <= probe.bytes + expected.bytes);
        assert_eq!(tx.appended_bytes(), 0);
        tx.commit()?;

        let mut out = Vec::new();
        blob.read_range(&receipt, 0, payload.len() as u64, &mut out)?;
        assert_eq!(out, payload);
        let mut manifest = blob.manifest(&receipt)?;
        assert!(manifest.next_chunk()?.is_some());
        assert!(manifest.next_chunk()?.is_none());
        Ok(())
    }
}
