use crate::blob::journal::MAX_FRAMES;
use contracts::slab::{Codec, ExtentPtr, PTR_DELTA_BYTES, PTR_INLINE_BYTES};
use model::*;
use volume::{Store, budget::MemoryLease, journal::Record};

pub(super) const MUTATION_BYTES: usize = 4 + 32 + 4 + 32;
pub(super) const MAX_DESCRIPTOR_BYTES: usize = 4 + MAX_RESULT_BYTES + MAX_FRAMES * PTR_DELTA_BYTES;
pub(super) const DESCRIPTOR_MEMORY: usize = 2 * MAX_DESCRIPTOR_BYTES + 1024;

pub(super) fn key_hash(dataset: DatasetId, key: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&dataset.0.to_be_bytes());
    hash.update(key.as_bytes());
    *hash.finalize().as_bytes()
}

pub(super) fn encode_descriptor(object: &ObjectInfo, ptrs: &[ExtentPtr]) -> Result<Vec<u8>> {
    let object = encode_publication_result(object)?;
    let object_len = model::binary::checked_u32_len(object.len(), "journal_object_descriptor")?;
    let mut bytes = Vec::with_capacity(4 + object.len() + ptrs.len() * PTR_DELTA_BYTES);
    bytes.extend(object_len.to_be_bytes());
    bytes.extend(object);
    for ptr in ptrs {
        ptr.encode_into(&mut bytes)?;
    }
    Ok(bytes)
}

pub(super) struct Descriptor {
    pub object: ObjectInfo,
    pub ptrs: Vec<ExtentPtr>,
    pub memory: MemoryLease,
}

pub(super) struct Entry {
    key_hash: [u8; 32],
    description_bytes: usize,
    description_hash: [u8; 32],
}

pub(super) fn descriptor_parts(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (size, contents) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    let size = u32::from_be_bytes(*size) as usize;
    let (object, ptr_bytes) = contents
        .split_at_checked(size)
        .filter(|_| size <= MAX_RESULT_BYTES)
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    Ok((object, ptr_bytes))
}

fn decode_ptrs(mut bytes: &[u8]) -> Result<Vec<ExtentPtr>> {
    let mut ptrs = Vec::with_capacity(bytes.len() / PTR_INLINE_BYTES);
    while !bytes.is_empty() {
        let Some(&codec_raw) = bytes.get(4) else {
            return Err(Error::corruption(
                "truncated Native S3 journal ExtentPtr table",
            ));
        };
        let encoded_len = match Codec::from_u8(codec_raw) {
            Some(Codec::Delta) => PTR_DELTA_BYTES,
            Some(Codec::Zero | Codec::Raw | Codec::Zstd) => PTR_INLINE_BYTES,
            None => {
                return Err(Error::corruption("unknown ExtentPtr codec in S3 journal"));
            }
        };
        let (head, rest) = bytes
            .split_at_checked(encoded_len)
            .ok_or_else(|| Error::corruption("truncated Native S3 journal ExtentPtr entry"))?;
        ptrs.push(ExtentPtr::decode(head)?);
        if ptrs.len() > MAX_FRAMES {
            return Err(Error::corruption(
                "Native S3 journal ExtentPtr count exceeds bound",
            ));
        }
        bytes = rest;
    }
    Ok(ptrs)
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
            || bytes != description_bytes as u64
        {
            return Err(Error::corruption(
                "Native S3 journal descriptor exceeds its bound",
            ));
        }
        Ok(Self {
            key_hash: model::binary::read_bytes::<32>(&mutation[4..36])?,
            description_bytes,
            description_hash: model::binary::read_bytes::<32>(&mutation[40..])?,
        })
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
        let (object, ptrs) = self.parse_descriptor(&bytes)?;
        drop(bytes);
        Self::finish_descriptor(memory, object, ptrs)
    }

    fn parse_descriptor(&self, bytes: &[u8]) -> Result<(ObjectInfo, Vec<ExtentPtr>)> {
        let (object, ptr_bytes) = descriptor_parts(bytes)?;
        let object = decode_publication_result(object)?;
        let ptrs = decode_ptrs(ptr_bytes)?;
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::corruption(
                "Native S3 journal descriptor is not a Blob",
            ));
        };
        if key_hash(object.dataset_id, &object.key) != self.key_hash
            || object.size != ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum::<u64>()
            || object.size > contracts::MAX_BUFFERED_PUT_BYTES as u64
            || object.content_hash != Some(receipt.content_hash)
        {
            return Err(Error::corruption(
                "Native S3 journal descriptor identity differs",
            ));
        }
        Ok((object, ptrs))
    }

    fn finish_descriptor(
        mut memory: MemoryLease,
        object: ObjectInfo,
        ptrs: Vec<ExtentPtr>,
    ) -> Result<Descriptor> {
        memory.resize(
            object.key.capacity()
                + object.application_metadata.capacity()
                + ptrs.capacity() * size_of::<ExtentPtr>()
                + 1024,
        )?;
        Ok(Descriptor {
            object,
            ptrs,
            memory,
        })
    }
}
