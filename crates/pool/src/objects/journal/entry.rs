use crate::blob::{
    EncodedBlob,
    journal::{FRAME_BYTES, Frame, MAX_FRAMES},
};
use model::*;
use volume::{Store, budget::MemoryLease, journal::Record};

pub(super) const MUTATION_BYTES: usize = 4 + 32 + 4 + 32;
pub(super) const MAX_DESCRIPTOR_BYTES: usize = 4 + MAX_RESULT_BYTES + MAX_FRAMES * FRAME_BYTES;
pub(super) const DESCRIPTOR_MEMORY: usize = 2 * MAX_DESCRIPTOR_BYTES + 1024;

pub(super) fn key_hash(dataset: DatasetId, key: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&dataset.0.to_be_bytes());
    hash.update(key.as_bytes());
    *hash.finalize().as_bytes()
}

pub(super) fn encode_descriptor(object: &ObjectInfo, encoded: &EncodedBlob) -> Result<Vec<u8>> {
    let object = encode_publication_result(object)?;
    let object_len = model::binary::checked_u32_len(object.len(), "journal_object_descriptor")?;
    let mut bytes = Vec::with_capacity(4 + object.len() + encoded.chunks.len() * FRAME_BYTES);
    bytes.extend(object_len.to_be_bytes());
    bytes.extend(object);
    Frame::encode_specs(encoded, &mut bytes)?;
    Ok(bytes)
}

pub(super) struct Descriptor {
    pub object: ObjectInfo,
    pub frames: Vec<Frame>,
    pub memory: MemoryLease,
}

pub(super) struct Entry {
    key_hash: [u8; 32],
    bytes: u64,
    description_bytes: usize,
    description_hash: [u8; 32],
}

pub(super) fn descriptor_parts(bytes: &[u8]) -> Result<(&[u8], &[[u8; FRAME_BYTES]])> {
    let (size, contents) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    let size = u32::from_be_bytes(*size) as usize;
    let (object, frame_bytes) = contents
        .split_at_checked(size)
        .filter(|_| size <= MAX_RESULT_BYTES)
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    let (specs, remainder) = frame_bytes.as_chunks::<FRAME_BYTES>();
    if !remainder.is_empty() || specs.len() > MAX_FRAMES {
        return Err(Error::corruption(
            "Native S3 journal frame table length differs",
        ));
    }
    Ok((object, specs))
}

impl Entry {
    pub fn mutation(key: [u8; 32], description: &[u8]) -> Result<[u8; MUTATION_BYTES]> {
        let description_len =
            model::binary::checked_u32_len(description.len(), "journal_entry_description")?;
        let mut mutation = [0; MUTATION_BYTES];
        mutation[..4].copy_from_slice(super::OBJ2_MAGIC);
        mutation[4..36].copy_from_slice(&key);
        mutation[36..40].copy_from_slice(&description_len.to_be_bytes());
        mutation[40..].copy_from_slice(blake3::hash(description).as_bytes());
        Ok(mutation)
    }

    pub(super) fn decode_shared(record: &Record, mutation: &[u8]) -> Result<Self> {
        let bytes = record.payload_bytes();
        if mutation.len() != MUTATION_BYTES || &mutation[..4] != super::OBJ2_MAGIC {
            return Err(Error::corruption("unknown Native S3 publication record"));
        }
        let description_bytes = model::binary::read_u32_be(&mutation[36..40])? as usize;
        if !(4..=MAX_DESCRIPTOR_BYTES).contains(&description_bytes)
            || bytes < description_bytes as u64
            || bytes - description_bytes as u64 > contracts::MAX_BUFFERED_PUT_BYTES as u64
        {
            return Err(Error::corruption(
                "Native S3 journal descriptor exceeds its bound",
            ));
        }
        Ok(Self {
            key_hash: model::binary::read_bytes::<32>(&mutation[4..36])?,
            bytes,
            description_bytes,
            description_hash: model::binary::read_bytes::<32>(&mutation[40..])?,
        })
    }

    pub(super) fn body_offset(&self) -> u64 {
        self.description_bytes as u64
    }

    pub(super) fn describe_with(
        &self,
        store: &Store,
        read: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<Descriptor> {
        let memory = store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let mut bytes = vec![0; self.description_bytes];
        read(&mut bytes)?;
        if *blake3::hash(&bytes).as_bytes() != self.description_hash {
            return Err(Error::corruption(
                "Native S3 journal descriptor digest differs",
            ));
        }
        let (object, frames) = self.parse_descriptor(&bytes)?;
        drop(bytes);
        Self::finish_descriptor(memory, object, frames)
    }

    fn parse_descriptor(&self, bytes: &[u8]) -> Result<(ObjectInfo, Vec<Frame>)> {
        let (object, specs) = descriptor_parts(bytes)?;
        let object = decode_publication_result(object)?;
        let frames = specs
            .iter()
            .map(Frame::decode)
            .collect::<Result<Vec<_>>>()?;
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::corruption(
                "Native S3 journal descriptor is not a Blob",
            ));
        };
        let stored = self.bytes - self.description_bytes as u64;
        if key_hash(object.dataset_id, &object.key) != self.key_hash
            || object.size != frames.iter().map(|frame| frame.logical()).sum::<u64>()
            || stored != frames.iter().map(|frame| frame.stored()).sum::<u64>()
            || object.size > contracts::MAX_BUFFERED_PUT_BYTES as u64
            || object.content_hash != Some(receipt.content_hash)
        {
            return Err(Error::corruption(
                "Native S3 journal descriptor identity differs",
            ));
        }
        Ok((object, frames))
    }

    fn finish_descriptor(
        mut memory: MemoryLease,
        object: ObjectInfo,
        frames: Vec<Frame>,
    ) -> Result<Descriptor> {
        memory.resize(
            object.key.capacity()
                + object.application_metadata.capacity()
                + frames.capacity() * size_of::<Frame>()
                + 1024,
        )?;
        Ok(Descriptor {
            object,
            frames,
            memory,
        })
    }
}
