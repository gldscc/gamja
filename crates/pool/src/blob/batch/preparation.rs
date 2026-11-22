//! Published-root lookup and content checks before checkpoint writer admission.
use super::{
    Chunk, DatasetId, Locator, MemoryLease, Result, Store, WriteCost, comparison_bytes, keys,
};
use crate::blob::{EncodedBlob, read};

#[derive(Clone, Copy)]
pub(super) struct ObservedChunk {
    pub location: Option<Locator>,
    verified: bool,
}

impl ObservedChunk {
    pub(super) fn verifies(self, current: Locator) -> bool {
        self.verified && self.location == Some(current)
    }
}

pub(crate) struct ProjectionPreparation<'a> {
    inputs: &'a [&'a EncodedBlob],
    pub(super) store: &'a Store,
    pub(super) generation: u64,
    pub(super) root: Option<volume::Address>,
    pub(super) cost: WriteCost,
    pub(super) rows: Vec<Vec<ObservedChunk>>,
    _memory: MemoryLease,
}

impl<'a> ProjectionPreparation<'a> {
    pub(crate) fn build(
        store: &'a Store,
        blobs: &'a [&'a EncodedBlob],
        reuse_canonical: bool,
    ) -> Result<Self> {
        let count = blobs.iter().map(|blob| blob.chunks.len()).sum::<usize>();
        if blobs.len() > crate::blob::MAX_ATOMIC_BLOBS || count > crate::blob::MAX_ATOMIC_CHUNKS {
            return Err(model::Error::ResourceExhausted(
                "Blob checkpoint preparation exceeds batch limits".into(),
            ));
        }
        let view = store.snapshot()?;
        let mut memory = store.reserve_memory(
            count
                * (size_of::<ObservedChunk>()
                    + size_of::<(DatasetId, model::ChunkId, Option<Locator>)>())
                + blobs.len() * size_of::<Vec<ObservedChunk>>(),
        )?;
        let mut rows = Vec::with_capacity(blobs.len());
        let mut unique = Vec::<(DatasetId, model::ChunkId, Option<Locator>)>::with_capacity(count);
        let mut cost = WriteCost::default();
        let mut canonical = None;
        let mut scratch = store.reserve_memory(0)?;
        for blob in blobs {
            let mut row = Vec::with_capacity(blob.chunks.len());
            for chunk in &blob.chunks {
                let location = if let Some((_, _, location)) = unique
                    .iter()
                    .find(|(dataset, hash, _)| *dataset == blob.dataset && *hash == chunk.hash)
                {
                    *location
                } else {
                    let location = read::lookup(&view, blob.dataset, chunk.hash)?;
                    cost = cost
                        + WriteCost {
                            operations: 1,
                            bytes: keys::index(blob.dataset, chunk.hash).len(),
                        };
                    if let Some(location) = location {
                        cost = cost
                            + WriteCost {
                                operations: 1,
                                bytes: keys::locator(blob.dataset, location.handle).len(),
                            };
                    }
                    unique.push((blob.dataset, chunk.hash, location));
                    location
                };
                let mut verified = false;
                if let Some(location) = location
                    && carries_body(chunk)
                    && chunk.verified != Some(location)
                {
                    let needed = comparison_bytes(chunk, location);
                    if needed > scratch.bytes() {
                        scratch.resize(needed)?;
                    }
                    chunk.verify_contents_reusing(
                        &mut |address, output| view.read_bytes(address, output),
                        location,
                        reuse_canonical.then_some(&mut canonical),
                    )?;
                    verified = true;
                }
                row.push(ObservedChunk { location, verified });
            }
            rows.push(row);
        }
        drop(unique);
        memory.resize(
            count * size_of::<ObservedChunk>() + blobs.len() * size_of::<Vec<ObservedChunk>>(),
        )?;
        Ok(Self {
            inputs: blobs,
            store,
            generation: view.generation(),
            root: view.root(),
            cost,
            rows,
            _memory: memory,
        })
    }

    pub(crate) fn matches(&self, blobs: &[&EncodedBlob]) -> bool {
        std::ptr::eq(self.inputs, blobs)
    }
}

fn carries_body(chunk: &Chunk) -> bool {
    chunk.payload.is_some() || chunk.journal.is_some()
}
