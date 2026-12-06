use super::compression;
use contracts::slab::{ContentId, ExtentPtr};
use model::{ChunkId, Error, Result};
use replication::slab::{
    SlabFabric,
    codec::{PooledCompressor, global_codec_pool, should_try_compress},
};
use std::ops::Range;
use volume::{Store, budget::MemoryLease};

#[cfg(test)]
thread_local! { static CREATED_CONTEXTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(super) fn created_contexts() -> usize {
    CREATED_CONTEXTS.with(std::cell::Cell::get)
}

pub(crate) struct Context {
    codec: Option<PooledCompressor<'static>>,
    memory: Option<MemoryLease>,
}

impl Context {
    pub(super) fn new() -> Self {
        let context = Self {
            codec: None,
            memory: None,
        };
        #[cfg(test)]
        CREATED_CONTEXTS.with(|count| count.set(count.get() + 1));
        context
    }

    pub(super) fn reserve(&mut self, store: &Store) -> Result<()> {
        if self.memory.is_none() {
            self.memory = Some(store.reserve_memory(super::CODEC_BYTES)?);
        }
        Ok(())
    }

    pub(super) fn encode<'a>(&'a mut self, raw: &'a [u8]) -> Result<(u8, &'a [u8])> {
        debug_assert!(self.memory.is_some());
        if self.codec.is_none() {
            self.codec = Some(global_codec_pool().checkout_compressor()?);
        }
        let Some(codec) = self.codec.as_mut() else {
            return Err(Error::InvalidArgument(
                "pooled compressor missing after initialization".into(),
            ));
        };
        let (compressed, out) = codec.encode_slice(raw)?;
        Ok((
            if compressed {
                compression::ZSTD
            } else {
                compression::RAW
            },
            out,
        ))
    }
}

pub(crate) enum Payload {
    Owned { codec: u8, bytes: Vec<u8> },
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
            Self::Borrowed(bytes) => Payload::Owned {
                codec: compression::RAW,
                bytes: bytes.to_vec(),
            },
            Self::Frozen(body, range) => Payload::SharedRaw(body.slice(range)),
        }
    }
}

impl Payload {
    pub fn codec(&self) -> u8 {
        match self {
            Self::Owned { codec, .. } => *codec,
            Self::SharedRaw(_) => compression::RAW,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned { bytes, .. } => bytes,
            Self::SharedRaw(bytes) => bytes,
        }
    }

    pub(super) fn owned_capacity(&self) -> usize {
        match self {
            Self::Owned { bytes, .. } => bytes.capacity(),
            Self::SharedRaw(_) => 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn owned_bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Owned { bytes, .. } => bytes,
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
    pub logical: u32,
    pub payload: Option<Payload>,
    pub journal: Option<JournalFrame>,
    pub verified: Option<ExtentPtr>,
}

fn encode_payload(
    raw: RawInput<'_>,
    try_compress: impl FnOnce(&[u8]) -> Result<Option<(u8, Vec<u8>)>>,
) -> Result<Payload> {
    if should_try_compress(raw.as_slice())
        && let Some((codec, bytes)) = try_compress(raw.as_slice())?
    {
        return Ok(Payload::Owned { codec, bytes });
    }
    Ok(raw.into_payload())
}

impl Chunk {
    pub(super) fn encode_input(
        fabric: Option<&SlabFabric>,
        raw: RawInput<'_>,
        compressor: &mut Option<Context>,
        store: &Store,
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
                logical,
                payload: None,
                journal: None,
                verified: Some(ptr),
            });
        }
        let compressor = compressor.get_or_insert_with(Context::new);
        let payload = encode_payload(raw, |bytes| {
            compressor.reserve(store)?;
            Ok(match compressor.encode(bytes)? {
                (compression::RAW, _) => None,
                (codec, stored) => Some((codec, stored.to_vec())),
            })
        })?;
        Ok(Self {
            hash,
            logical,
            journal: None,
            payload: Some(payload),
            verified: None,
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
