//! Bounded journal form of an already encoded native chunk plan.
use super::{
    EncodedBlob, NativeBlob,
    encoded::{Chunk, JournalFrame, Payload},
    format::corrupt,
    read,
};
use ::blob::{chunking, compression};
use model::{ChunkId, DatasetId, Error, PreparedReceipt, Result};
use std::{io::Write, ops::Range};
use volume::{Snapshot, budget::WriteCost};

const DEDUP: u8 = 255;
pub(crate) const FRAME_BYTES: usize = 1 + 4 + 4 + 32 + 32;
pub(crate) const MAX_FRAMES: usize = super::MAX_SMALL_BYTES.div_ceil(chunking::MIN_BYTES);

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

/// Cost of a segmented journal projection if every carried frame needs a new locator.
pub(crate) fn checkpoint_cost(receipt: &PreparedReceipt, frames: &[Frame]) -> WriteCost {
    use super::{
        format::{Block, Locator, MAX_BLOCK_CHUNKS, Stage},
        keys,
    };
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    let stage = keys::stage(dataset, operation).len();
    let mut cost = checkpoint_operation_identity_cost(receipt)
        + WriteCost {
            operations: 1,
            bytes: stage + Stage::INLINE_BYTES,
        };
    let index = keys::index(dataset, ChunkId([0; 32])).len();
    let locator = keys::locator(dataset, 0).len();
    for frame in frames {
        cost = cost
            + if frame.codec == DEDUP {
                WriteCost {
                    operations: 2,
                    bytes: index + locator,
                }
            } else {
                WriteCost {
                    operations: 4,
                    bytes: 2 * (index + locator) + 8 + Locator::ENCODED_BYTES,
                }
            };
    }
    for block in frames.chunks(MAX_BLOCK_CHUNKS) {
        cost = cost
            + WriteCost {
                operations: 1,
                bytes: keys::MANIFEST_KEY_BYTES + Block::encoded_len(block.len()),
            };
    }
    cost
}

pub(crate) fn checkpoint_counter_cost(dataset: DatasetId) -> WriteCost {
    WriteCost {
        operations: 2,
        bytes: 2 * super::keys::handle_counter(dataset).len() + 8,
    }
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
    pub(crate) fn encode_specs(blob: &EncodedBlob, out: &mut Vec<u8>) {
        for chunk in &blob.chunks {
            let (codec, stored, checksum) = match &chunk.payload {
                None => (DEDUP, 0, ChunkId([0; 32])),
                Some(payload) if payload.codec() == compression::RAW => {
                    (payload.codec(), chunk.logical, chunk.hash)
                }
                Some(payload) => (
                    payload.codec(),
                    payload.as_slice().len() as u32,
                    ChunkId::from_bytes(payload.as_slice()),
                ),
            };
            out.push(codec);
            out.extend(chunk.logical.to_be_bytes());
            out.extend(stored.to_be_bytes());
            out.extend(chunk.hash.0);
            out.extend(checksum.0);
        }
    }

    pub(crate) fn decode(bytes: &[u8; FRAME_BYTES]) -> Result<Self> {
        let frame = Self {
            codec: bytes[0],
            logical: u32::from_be_bytes(bytes[1..5].try_into().unwrap()),
            stored: u32::from_be_bytes(bytes[5..9].try_into().unwrap()),
            hash: ChunkId(bytes[9..41].try_into().unwrap()),
            checksum: ChunkId(bytes[41..73].try_into().unwrap()),
        };
        if frame.logical == 0
            || frame.logical as usize > chunking::MAX_BYTES
            || !match frame.codec {
                compression::RAW => frame.stored == frame.logical && frame.checksum == frame.hash,
                compression::ZSTD => frame.stored > 0 && frame.stored < frame.logical,
                DEDUP => frame.stored == 0 && frame.checksum == ChunkId([0; 32]),
                _ => false,
            }
        {
            return Err(corrupt("invalid encoded Native S3 journal frame"));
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

    pub(crate) fn verify_stored(
        self,
        mut at: u64,
        scratch: &mut [u8; volume::PAGE_BYTES],
        read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        if self.codec == DEDUP {
            return Ok(());
        }
        let mut digest = blake3::Hasher::new();
        let mut remaining = self.stored as usize;
        while remaining != 0 {
            let bytes = remaining.min(scratch.len());
            read(at, &mut scratch[..bytes])?;
            digest.update(&scratch[..bytes]);
            remaining -= bytes;
            at += bytes as u64;
        }
        if digest.finalize().as_bytes() != &self.checksum.0 {
            return Err(corrupt("encoded Native S3 journal frame digest differs"));
        }
        Ok(())
    }

    pub(crate) fn fetch(
        self,
        offset: u64,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut bytes = vec![0; self.stored as usize];
        read(offset, &mut bytes)?;
        if ChunkId::from_bytes(&bytes) != self.checksum {
            return Err(corrupt("encoded Native S3 journal frame digest differs"));
        }
        Ok(bytes)
    }

    fn existing(self, snapshot: &Snapshot, dataset: DatasetId) -> Result<super::format::Locator> {
        read::lookup(snapshot, dataset, self.hash)?
            .filter(|location| location.logical_bytes == self.logical)
            .ok_or_else(|| corrupt("approved deduplication frame lost its source"))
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
        return Err(Error::InvalidArgument("range exceeds Native S3 object"));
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
                        while chunks
                            .peek()
                            .is_some_and(|next| matches!(next.payload, Some(Payload::SharedRaw(_))))
                        {
                            position += chunks.next().unwrap().logical as usize;
                        }
                        return Some(&self.body_backing.as_ref().unwrap()[start..position]);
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
                logical: frame.logical,
                payload: None,
                journal: None,
                verified: None,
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
                    chunk.payload = Some(Payload::Owned {
                        codec: frame.codec,
                        bytes: frame.fetch(at, &mut fetch)?,
                    });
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
            backing_bytes: 0,
            body_backing: None,
            deferred: None,
            _verified_view: None,
            _memory: memory,
        })
    }

    pub(crate) fn read_journal(
        receipt: &PreparedReceipt,
        snapshot: &Snapshot,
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
                raw = read::chunk(snapshot, frame.existing(snapshot, receipt.dataset_id)?)?;
                raw.as_slice()
            } else {
                encoded = frame.fetch(at, &mut fetch)?;
                let bytes = decoder.decode(frame.codec, &encoded, frame.logical as usize)?;
                if !frame.is_raw() && ChunkId::from_bytes(bytes) != frame.hash {
                    return Err(corrupt("decoded Native S3 journal chunk digest differs"));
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
            operation_id: model::OperationId(journal.next_operation_id()?),
            content_hash: ChunkId::from_bytes(&payload),
            logical_bytes: payload.len() as u64,
        };
        let approved = journal.append(&payload)?.publish(b"singleton")?;
        let frame = [Frame::raw(receipt.content_hash, payload.len() as u32)];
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
        assert_eq!(
            expected,
            WriteCost {
                operations: 11,
                bytes: 585
            }
        );
        let receipts = blob.prepare_named_encoded_in(
            &mut tx,
            &[&encoded],
            Some(&[receipt.operation_id]),
            None,
        )?;
        assert_eq!(receipts, [receipt.clone()]);
        assert_eq!(tx.write_cost(), probe + expected);
        assert_eq!(tx.appended_bytes(), 0);
        tx.commit()?;

        let mut manifest = blob.manifest(&receipt)?;
        let chunk = manifest.next_chunk()?.unwrap();
        assert_eq!(
            manifest.locator(chunk.handle)?.address,
            direct(0, payload.len())?
        );
        assert!(manifest.next_chunk()?.is_none());
        Ok(())
    }
}
