use super::{
    format::{self, Locator},
    read,
};
use ::blob::compression;
use model::{ChunkId, Error, Result};
use volume::{Snapshot, Store, budget::MemoryLease};

#[cfg(test)]
thread_local! { static CREATED_CONTEXTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(super) fn created_contexts() -> usize {
    CREATED_CONTEXTS.with(std::cell::Cell::get)
}

pub(crate) struct Context {
    codec: compression::Compressor,
    _memory: MemoryLease,
}
impl Context {
    fn new(store: &Store) -> Result<Self> {
        let memory = store.reserve_memory(super::CODEC_BYTES)?;
        let context = Self {
            codec: compression::Compressor::new()?,
            _memory: memory,
        };
        #[cfg(test)]
        CREATED_CONTEXTS.with(|count| count.set(count.get() + 1));
        Ok(context)
    }
}

pub(crate) struct Payload {
    pub codec: u8,
    pub bytes: Vec<u8>,
}
pub(crate) struct Chunk {
    pub hash: ChunkId,
    pub logical: u32,
    pub payload: Option<Payload>,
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
        let hash = ChunkId::from_bytes(raw);
        if let Some(location) = read::lookup(snapshot, dataset, hash)? {
            if location.logical_bytes as usize != raw.len()
                || read::chunk(snapshot, location)? != raw
            {
                return Err(format::corrupt(
                    "hash collision or incorrect native deduplication candidate",
                ));
            }
            return Ok(Self {
                hash,
                logical: raw.len() as u32,
                payload: None,
                verified: Some(location),
            });
        }
        if compressor.is_none() {
            *compressor = Some(Context::new(store)?)
        }
        let (codec, bytes) = compressor.as_mut().unwrap().codec.encode(raw)?;
        Ok(Self {
            hash,
            logical: raw.len() as u32,
            payload: Some(Payload {
                codec,
                bytes: bytes.to_vec(),
            }),
            verified: None,
        })
    }
    pub fn verify(&mut self, snapshot: &Snapshot, location: Locator) -> Result<()> {
        if location.hash != self.hash || location.logical_bytes != self.logical {
            return Err(format::corrupt(
                "concurrent native deduplication candidate differs",
            ));
        }
        let expected = if let Some(payload) = &self.payload {
            compression::decode_borrowed(payload.codec, &payload.bytes, self.logical as usize)?
        } else if let Some(old) = self.verified {
            std::borrow::Cow::Owned(read::chunk(snapshot, old)?)
        } else {
            return Err(format::corrupt("encoded chunk has no content source"));
        };
        if expected.as_ref() != read::chunk(snapshot, location)? {
            return Err(format::corrupt(
                "hash collision on concurrent native insertion",
            ));
        }
        self.verified = Some(location);
        self.payload = None;
        Ok(())
    }
    pub fn same_payload(&self, other: &Self) -> Result<bool> {
        if self.hash != other.hash || self.logical != other.logical {
            return Ok(false);
        }
        match (&self.payload, &other.payload, self.verified, other.verified) {
            (Some(a), Some(b), _, _) => Ok(a.codec == b.codec && a.bytes == b.bytes),
            (_, _, Some(a), Some(b)) => Ok(a == b),
            _ => Err(Error::Conflict(
                "native deduplication changed; encode outside the transaction and retry".into(),
            )),
        }
    }
}
