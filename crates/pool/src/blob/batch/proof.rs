//! Verify repeated approved frames against a frozen canonical body, before writer admission.
use super::{Chunk, Locator, MemoryLease, Result, Store, comparison_bytes};
use crate::blob::{EncodedBlob, MAX_ATOMIC_BLOBS, read};

pub(crate) struct ProjectionProofs<'a> {
    store: &'a Store,
    verified: Vec<(&'a Chunk, Locator)>,
    memory: MemoryLease,
}

impl<'a> ProjectionProofs<'a> {
    pub(crate) fn build(store: &'a Store, blobs: &[&'a EncodedBlob]) -> Result<Option<Self>> {
        if blobs.len() > MAX_ATOMIC_BLOBS
            || blobs.iter().any(|blob| {
                !matches!(&blob.chunks[..], [chunk] if chunk.journal.is_some() && chunk.payload.is_none())
            })
        {
            return Ok(None);
        }
        let same = |a: &EncodedBlob, b: &EncodedBlob| {
            a.dataset == b.dataset && a.chunks[0].hash == b.chunks[0].hash
        };
        let mut groups = blobs
            .iter()
            .enumerate()
            .filter(|&(index, blob)| {
                blobs[index + 1..].iter().any(|other| same(blob, other))
                    && !blobs[..index].iter().any(|other| same(blob, other))
            })
            .peekable();
        if groups.peek().is_none() {
            return Ok(None);
        }
        let view = store.snapshot()?;
        let memory = store.reserve_memory(blobs.len() * size_of::<(&Chunk, Locator)>())?;
        let mut verified = Vec::with_capacity(blobs.len());
        let mut scratch = store.reserve_memory(0)?;
        for (index, first) in groups {
            let Some(location) = read::lookup(&view, first.dataset, first.chunks[0].hash)? else {
                continue;
            };
            let mut canonical = None;
            for blob in blobs[index..].iter().filter(|blob| same(first, blob)) {
                let chunk = &blob.chunks[0];
                let needed = comparison_bytes(chunk, location);
                if needed > scratch.bytes() {
                    scratch.resize(needed)?;
                }
                chunk.verify_contents_reusing(
                    &mut |address, bytes| view.read_bytes(address, bytes),
                    location,
                    Some(&mut canonical),
                )?;
                verified.push((chunk, location));
            }
        }
        Ok((!verified.is_empty()).then_some(Self {
            store,
            verified,
            memory,
        }))
    }

    pub(super) fn verifies(&self, chunk: &Chunk, location: Locator) -> bool {
        self.verified
            .iter()
            .any(|&(input, canonical)| std::ptr::eq(input, chunk) && canonical == location)
    }

    pub(in crate::blob) fn belongs_to(&self, store: &Store) -> bool {
        std::ptr::eq(self.store, store)
    }

    pub(in crate::blob) fn bytes(&self) -> usize {
        self.memory.bytes()
    }
}
