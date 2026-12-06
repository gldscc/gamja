use super::compression;
use contracts::slab::{ContentId, ExtentPtr};
use model::{ChunkId, Error, Result, cdc::SuperFeatureSketch};
use replication::slab::SlabFabric;
use std::ops::Range;

pub(crate) enum Payload {
    Owned(Vec<u8>),
    // The chunk digest binds this exact immutable slice of its original body.
    SharedRaw(bytes::Bytes),
}

pub(super) enum RawInput<'a> {
    Borrowed(&'a [u8]),
    Frozen(&'a bytes::Bytes, Range<usize>),
}

impl RawInput<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Frozen(body, range) => &body[range.clone()],
        }
    }

    fn into_payload(self) -> Payload {
        match self {
            Self::Borrowed(bytes) => Payload::Owned(bytes.to_vec()),
            Self::Frozen(body, range) => Payload::SharedRaw(body.slice(range)),
        }
    }
}

impl Payload {
    pub fn codec(&self) -> u8 {
        compression::RAW
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::SharedRaw(bytes) => bytes,
        }
    }

    pub(super) fn owned_capacity(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.capacity(),
            Self::SharedRaw(_) => 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn owned_bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::SharedRaw(_) => panic!("fixture requires owned payload"),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct JournalFrame {
    pub address: volume::Address,
    pub codec: u8,
    pub stored: u32,
    pub checksum: ChunkId,
}

pub(crate) struct Chunk {
    pub hash: ChunkId,
    pub sketch: SuperFeatureSketch,
    pub logical: u32,
    pub payload: Option<Payload>,
    pub journal: Option<JournalFrame>,
    pub verified: Option<ExtentPtr>,
    pub staged: Option<ExtentPtr>,
}

impl Chunk {
    pub(super) fn encode_input(
        fabric: Option<&SlabFabric>,
        raw: RawInput<'_>,
        sketch: SuperFeatureSketch,
    ) -> Result<Self> {
        let bytes = raw.as_slice();
        let logical = model::binary::checked_u32_len(bytes.len(), "blob_chunk_logical_bytes")?;
        let hash = ChunkId::from_bytes(bytes);
        if let Some(ptr) = fabric.and_then(|f| f.cas_index().lookup_live_ptr(ContentId(hash.0))) {
            if ptr.raw_len != logical {
                return Err(Error::corruption(
                    "hash collision or incorrect native deduplication candidate",
                ));
            }
            return Ok(Self {
                hash,
                sketch,
                logical,
                payload: None,
                journal: None,
                verified: Some(ptr),
                staged: None,
            });
        }
        Ok(Self {
            hash,
            sketch,
            logical,
            journal: None,
            payload: Some(raw.into_payload()),
            verified: None,
            staged: None,
        })
    }

    pub(super) fn mark_verified(&mut self, ptr: ExtentPtr) {
        self.verified = Some(ptr);
        self.payload = None;
        self.journal = None;
    }

    pub(super) fn decode_raw_owned(codec: u8, bytes: &[u8], logical: usize) -> Result<Vec<u8>> {
        let borrowed = compression::decode_borrowed(codec, bytes, logical)?;
        Ok(borrowed.into_owned())
    }
}
