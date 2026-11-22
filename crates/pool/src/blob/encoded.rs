use super::{
    format::{self, Locator},
    read,
};
use ::blob::compression;
use model::{ChunkId, Error, Result};
use std::ops::Range;
use volume::{Snapshot, Store, budget::MemoryLease};

#[cfg(test)]
thread_local! { static CREATED_CONTEXTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(super) fn created_contexts() -> usize {
    CREATED_CONTEXTS.with(std::cell::Cell::get)
}

pub(crate) struct Context {
    codec: Option<compression::Compressor>,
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

    pub(super) fn release_workspace(&mut self) {
        self.codec = None;
        self.memory = None;
    }

    pub(super) fn encode<'a>(&'a mut self, raw: &'a [u8]) -> Result<(u8, &'a [u8])> {
        debug_assert!(self.memory.is_some());
        if self.codec.is_none() {
            self.codec = Some(compression::Compressor::new()?);
        }
        self.codec.as_mut().unwrap().encode(raw)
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
    pub verified: Option<Locator>,
}
impl Chunk {
    pub fn encode(
        snapshot: &Snapshot,
        dataset: model::DatasetId,
        raw: &[u8],
        compressor: &mut Option<Context>,
        store: &Store,
    ) -> Result<Self> {
        Self::encode_input(
            snapshot,
            dataset,
            RawInput::Borrowed(raw),
            compressor,
            store,
        )
    }

    pub(super) fn encode_input(
        snapshot: &Snapshot,
        dataset: model::DatasetId,
        raw: RawInput<'_>,
        compressor: &mut Option<Context>,
        store: &Store,
    ) -> Result<Self> {
        let bytes = raw.as_slice();
        let logical = bytes.len() as u32;
        let hash = ChunkId::from_bytes(bytes);
        if let Some(location) = read::lookup(snapshot, dataset, hash)? {
            if location.logical_bytes as usize != bytes.len()
                || read::chunk(snapshot, location)? != bytes
            {
                return Err(format::corrupt(
                    "hash collision or incorrect native deduplication candidate",
                ));
            }
            return Ok(Self {
                hash,
                logical,
                payload: None,
                journal: None,
                verified: Some(location),
            });
        }
        let compressor = compressor.get_or_insert_with(Context::new);
        let payload = if super::compressibility::should_try(bytes) {
            compressor.reserve(store)?;
            match compressor.encode(bytes)? {
                (compression::RAW, _) => raw.into_payload(),
                (codec, stored) => Payload::Owned {
                    codec,
                    bytes: stored.to_vec(),
                },
            }
        } else {
            raw.into_payload()
        };
        Ok(Self {
            hash,
            logical,
            journal: None,
            payload: Some(payload),
            verified: None,
        })
    }

    pub(super) fn encode_deferred(&mut self, compressor: &mut Context) -> Result<()> {
        if let Some(payload) = &mut self.payload {
            let (codec, bytes) = compressor.encode(payload.as_slice())?;
            if codec == compression::ZSTD {
                *payload = Payload::Owned {
                    codec,
                    bytes: bytes.to_vec(),
                };
            }
        }
        Ok(())
    }
    pub fn verify(&mut self, snapshot: &Snapshot, location: Locator) -> Result<()> {
        self.verify_contents(snapshot, location)?;
        self.mark_verified(location);
        Ok(())
    }

    pub(super) fn mark_verified(&mut self, location: Locator) {
        self.verified = Some(location);
        self.payload = None;
        self.journal = None;
    }

    pub(super) fn verify_contents(&self, snapshot: &Snapshot, location: Locator) -> Result<()> {
        self.verify_contents_reusing(
            &mut |address, output| snapshot.read_bytes(address, output),
            location,
            None,
        )
    }

    pub(super) fn verify_contents_reusing(
        &self,
        read: &mut dyn FnMut(volume::Address, &mut [u8]) -> Result<()>,
        location: Locator,
        mut canonical: Option<&mut Option<(Locator, Vec<u8>)>>,
    ) -> Result<()> {
        if location.hash != self.hash || location.logical_bytes != self.logical {
            return Err(format::corrupt(
                "concurrent native deduplication candidate differs",
            ));
        }
        // Keep the existing scratch bound by dropping the prior body before reading a new one.
        if let Some(cached) = canonical.as_deref_mut()
            && cached
                .as_ref()
                .is_some_and(|(previous, _)| *previous != location)
        {
            *cached = None;
        }
        let expected = if let Some(payload) = &self.payload {
            compression::decode_borrowed(
                payload.codec(),
                payload.as_slice(),
                self.logical as usize,
            )?
        } else if let Some(frame) = self.journal {
            let mut stored = vec![0; frame.stored as usize];
            read(frame.address, &mut stored)?;
            if ChunkId::from_bytes(&stored) != frame.checksum {
                return Err(format::corrupt("approved journal frame digest differs"));
            }
            std::borrow::Cow::Owned(compression::decode_owned(
                frame.codec,
                stored,
                self.logical as usize,
            )?)
        } else if let Some(old) = self.verified {
            std::borrow::Cow::Owned(read::chunk_with(old, read)?)
        } else {
            return Err(format::corrupt("encoded chunk has no content source"));
        };
        let equal = if let Some(cached) = canonical {
            let bytes = match cached {
                Some((_, bytes)) => bytes.as_slice(),
                None => cached
                    .insert((location, read::chunk_with(location, read)?))
                    .1
                    .as_slice(),
            };
            expected.as_ref() == bytes
        } else {
            expected.as_ref() == read::chunk_with(location, read)?
        };
        if !equal {
            return Err(format::corrupt(
                "hash collision on concurrent native insertion",
            ));
        }
        Ok(())
    }
    pub fn same_payload(
        &self,
        other: &Self,
        mut read: impl FnMut(volume::Address, &mut [u8]) -> Result<()>,
    ) -> Result<bool> {
        if self.hash != other.hash || self.logical != other.logical {
            return Ok(false);
        }
        if let (Some(a), Some(b)) = (self.journal, other.journal) {
            if (a.codec, a.stored, a.checksum) != (b.codec, b.stored, b.checksum) {
                return Ok(false);
            }
            if a.address == b.address {
                return Ok(true);
            }
            let mut left = [0; volume::PAGE_BYTES];
            let mut right = [0; volume::PAGE_BYTES];
            let mut at = 0;
            while at < a.stored {
                let length = (a.stored - at).min(volume::PAGE_BYTES as u32) as usize;
                let mut address = a.address;
                address.offset += at;
                read(address, &mut left[..length])?;
                address = b.address;
                address.offset += at;
                read(address, &mut right[..length])?;
                if left[..length] != right[..length] {
                    return Ok(false);
                }
                at += length as u32;
            }
            return Ok(true);
        }
        match (&self.payload, &other.payload, self.verified, other.verified) {
            (Some(a), Some(b), _, _) => Ok(a.codec() == b.codec() && a.as_slice() == b.as_slice()),
            (_, _, Some(a), Some(b)) => Ok(a == b),
            _ => Err(Error::Conflict(
                "native deduplication changed; encode outside the transaction and retry".into(),
            )),
        }
    }
}
