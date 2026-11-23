//! Verify repeated approved frames against a frozen canonical body, before writer admission.
use super::{Chunk, Locator, Result, Store, comparison_bytes};
use crate::blob::{EncodedBlob, read};

// Inline hints for short checkpoint prefixes. A larger prefix keeps the
// ordinary writer path and its existing limits.
const PROOF_SLOTS: usize = 4;

pub(crate) struct ProjectionProofs<'a> {
    store: &'a Store,
    verified: [Option<(&'a Chunk, Locator)>; PROOF_SLOTS],
}

impl<'a> ProjectionProofs<'a> {
    pub(crate) fn build(store: &'a Store, blobs: &[&'a EncodedBlob]) -> Result<Option<Self>> {
        if blobs.len() > PROOF_SLOTS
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
        let mut verified = [None; PROOF_SLOTS];
        let mut count = 0;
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
                verified[count] = Some((chunk, location));
                count += 1;
            }
        }
        Ok((count > 0).then_some(Self { store, verified }))
    }

    pub(super) fn verifies(&self, chunk: &Chunk, location: Locator) -> bool {
        self.verified
            .iter()
            .flatten()
            .any(|&(input, canonical)| std::ptr::eq(input, chunk) && canonical == location)
    }

    pub(in crate::blob) fn belongs_to(&self, store: &Store) -> bool {
        std::ptr::eq(self.store, store)
    }
}
