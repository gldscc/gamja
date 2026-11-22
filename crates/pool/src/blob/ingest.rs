//! Assemble native encoded frames while the verified upload body is arriving.
use super::{
    BASE_WORK_BYTES, EncodedBlob, MAX_SMALL_BYTES, NativeBlob,
    encoded::{Chunk, Context, Payload},
};
use ::blob::{chunking, compression};
use bytes::Bytes;
use model::{ChunkId, DatasetId, Error, Result};
use volume::{Snapshot, budget::MemoryLease};

const _: () = assert!(MAX_SMALL_BYTES.div_ceil(chunking::MIN_BYTES) <= u64::BITS as usize);

pub(crate) struct Ingest {
    blob: NativeBlob,
    dataset: DatasetId,
    compressor: Option<Context>,
    snapshot: Option<Snapshot>,
    deferred: u64,
    body: Vec<u8>,
    head: usize,
    scan: chunking::Scanner,
    chunks: Vec<Chunk>,
    hash: blake3::Hasher,
    hashed: usize,
    size: usize,
    memory: MemoryLease,
}

impl Ingest {
    pub(crate) fn new(blob: NativeBlob, dataset: DatasetId, size: usize) -> Result<Self> {
        if size == 0 || size > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument(
                "upload outside native preparation bound",
            ));
        }
        let store = blob.store();
        let memory = store.reserve_memory(BASE_WORK_BYTES + chunking::MAX_BYTES)?;
        let compressor = Some(Context::new());
        let snapshot = match store.snapshot() {
            Ok(snapshot) => Some(snapshot),
            Err(Error::ResourceExhausted(_)) => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            blob,
            dataset,
            memory,
            compressor,
            snapshot,
            deferred: 0,
            size,
            // One bounded input allocation serves every raw frame by reference.
            body: Vec::with_capacity(size),
            head: 0,
            scan: chunking::Scanner::default(),
            chunks: Vec::new(),
            hash: blake3::Hasher::new(),
            hashed: 0,
        })
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        // This path uses only its reserved codec workspace. Blob I/O is admitted later.
        let next = self
            .body
            .len()
            .checked_add(bytes.len())
            .filter(|&n| n <= self.size)
            .ok_or(Error::InvalidArgument(
                "prepared upload exceeds declared size",
            ))?;
        self.body.extend_from_slice(bytes);
        let eof = next == self.size;
        while let Some(length) = self.scan.cut(&self.body[self.head..], eof) {
            let raw = &self.body[self.head..self.head + length];
            let hash = if self.chunks.is_empty() {
                // The first chunk is already the object's prefix, with the same hash state.
                self.hash.update(raw);
                self.hashed = length;
                ChunkId(*self.hash.finalize().as_bytes())
            } else {
                ChunkId::from_bytes(raw)
            };
            let compressor = self.compressor.as_mut().unwrap();
            let mut payload = None;
            if super::compressibility::should_try(raw) {
                let fresh = self.snapshot.as_ref().is_some_and(|view| {
                    view.cached_key_absent(&super::keys::index(self.dataset, hash))
                });
                let reserved = if fresh {
                    match compressor.reserve(self.blob.store()) {
                        Ok(()) => true,
                        Err(Error::ResourceExhausted(_)) => false,
                        Err(error) => return Err(error),
                    }
                } else {
                    false
                };
                if reserved {
                    let (codec, stored) = compressor.encode(raw)?;
                    if codec != compression::RAW {
                        payload = Some(Payload::Owned {
                            codec,
                            bytes: stored.to_vec(),
                        });
                    }
                } else {
                    // Resolve uncertain or existing keys on the admitted storage worker.
                    self.deferred |= 1 << self.chunks.len();
                }
            }
            self.chunks.push(Chunk {
                hash,
                logical: length as u32,
                payload,
                journal: None,
                verified: None,
            });
            self.head += length;
        }
        if eof || (!self.chunks.is_empty() && next - self.hashed >= 2 * chunking::MAX_BYTES) {
            self.hash.update(&self.body[self.hashed..]);
            self.hashed = next;
        }
        if eof {
            self.snapshot = None;
            if self.deferred == 0 {
                self.compressor = None;
            } else if let Some(codec) = &mut self.compressor {
                // Deferred chunks may all be dedup hits. The finished ingress
                // must not hold codec workspace while waiting for a storage slot.
                codec.release_workspace();
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<EncodedBlob> {
        if self.body.len() != self.size {
            return Err(Error::InvalidArgument("prepared upload is incomplete"));
        }
        let mut backing_bytes = 0;
        let body_backing = if self.chunks.iter().any(|chunk| chunk.payload.is_none()) {
            backing_bytes = self.body.capacity();
            let backing = Bytes::from(self.body);
            let mut position = 0;
            for chunk in &mut self.chunks {
                let end = position + chunk.logical as usize;
                if chunk.payload.is_none() {
                    chunk.payload = Some(Payload::SharedRaw(backing.slice(position..end)));
                }
                position = end;
            }
            Some(backing)
        } else {
            drop(self.body);
            None
        };
        let mut blob = EncodedBlob {
            store_id: self.blob.store().id(),
            dataset: self.dataset,
            hash: ChunkId(*self.hash.finalize().as_bytes()),
            logical: self.size as u64,
            chunks: self.chunks,
            backing_bytes,
            body_backing,
            deferred: self.compressor.take().map(|codec| (self.deferred, codec)),
            _verified_view: None,
            _memory: self.memory,
        };
        blob.resize_payload_memory()?;
        Ok(blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn incompressible_upload_needs_no_codec_reservation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let free = store.limits().memory_bytes - store.budget_stats().used_bytes;
        let _pressure = store.reserve_memory(free - crate::blob::CODEC_BYTES + 1)?;
        let mut body = vec![0; 64 * 1024];
        let mut fixture = blake3::Hasher::new().update(b"credit test").finalize_xof();
        // A short trailing chunk is a legitimate compression candidate.
        fixture.fill(&mut body);
        let length = chunking::first(&body)?;
        body.truncate(length);
        assert!(!crate::blob::compressibility::should_try(&body));
        let mut ingest = Ingest::new(blob, DatasetId(7), body.len())?;
        ingest.feed(&body)?;
        let prepared = ingest.finish()?;
        assert!(prepared.deferred.is_none());
        assert_eq!(prepared.content_hash(), ChunkId::from_bytes(&body));
        assert_eq!(prepared.logical_bytes(), body.len() as u64);
        Ok(())
    }

    #[test]
    fn cold_index_defers_compression_until_same_dataset_bytes_are_verified() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(7);
        let body = vec![b'x'; 128 * 1024];
        let seed = blob.encode_small(dataset, &body)?;
        store.transaction(|tx| {
            blob.prepare_encoded_in(tx, &seed)?;
            Ok(())
        })?;
        drop(seed);
        let prepare = |dataset| -> Result<_> {
            let mut input = Ingest::new(blob.clone(), dataset, body.len())?;
            input.feed(&body)?;
            let plan = input.finish()?;
            assert!(plan.deferred.is_some());
            assert!(plan.chunks.iter().all(|chunk| {
                chunk
                    .payload
                    .as_ref()
                    .is_some_and(|payload| payload.codec() == ::blob::compression::RAW)
            }));
            Ok(plan)
        };
        let mut same = prepare(dataset)?;
        assert_eq!(same.backing_bytes, body.len());
        assert!(same._memory.bytes() >= 2 * body.len());
        blob.refresh_journal_encoded(&mut same)?;
        assert!(
            same.chunks
                .iter()
                .all(|chunk| chunk.payload.is_none() && chunk.verified.is_some())
        );
        assert!(same._verified_view.is_some());
        assert_eq!(same.backing_bytes, 0);
        assert!(same.body_backing.is_none());
        assert_eq!(store.activity().read_views, 1);
        drop(same);
        assert_eq!(store.activity().read_views, 0);

        let mut different = prepare(DatasetId(8))?;
        blob.refresh_journal_encoded(&mut different)?;
        assert!(different.chunks.iter().all(|chunk| {
            chunk.verified.is_none()
                && chunk
                    .payload
                    .as_ref()
                    .is_some_and(|payload| payload.codec() == ::blob::compression::ZSTD)
        }));
        Ok(())
    }

    #[test]
    fn fragmented_input_matches_the_canonical_cdc_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store)?;
        let dataset = DatasetId(2);
        let mut bytes = vec![0; MAX_SMALL_BYTES];
        blake3::Hasher::new()
            .update(b"fragmented native PUT")
            .finalize_xof()
            .fill(&mut bytes);
        let baseline = blob.encode_small(dataset, &bytes)?;
        for fragment in [8191, 31727, 65536, 262145, MAX_SMALL_BYTES] {
            let mut streamed = Ingest::new(blob.clone(), dataset, bytes.len())?;
            let backing = streamed.body.as_ptr();
            for piece in bytes.chunks(fragment) {
                streamed.feed(piece)?;
            }
            let mut streamed = streamed.finish()?;
            assert_eq!(baseline.hash, streamed.hash);
            assert_eq!(baseline.chunks.len(), streamed.chunks.len());
            let mut offset = 0;
            for (base, next) in baseline.chunks.iter().zip(&streamed.chunks) {
                assert_eq!((base.hash, base.logical), (next.hash, next.logical));
                let len = next.logical as usize;
                if let Some(Payload::SharedRaw(raw)) = &next.payload {
                    assert_eq!(raw.as_ptr(), backing.wrapping_add(offset));
                    assert_eq!(raw.as_ref(), &bytes[offset..offset + len]);
                }
                offset += len;
            }
            assert_eq!(streamed.backing_bytes, bytes.len());
            assert!(streamed.payload_frames().eq([bytes.as_slice()]));
            let a = streamed.chunks[0].logical as usize;
            let b = a + streamed.chunks[1].logical as usize;
            streamed.chunks[1].payload = None;
            assert!(streamed.payload_frames().eq([&bytes[..a], &bytes[b..]]));
        }
        let mut single = Ingest::new(blob.clone(), dataset, 6)?;
        single.feed(b"pre")?;
        single.feed(b"fix")?;
        single.feed(&[])?;
        let single = single.finish()?;
        assert_eq!(single.hash, ChunkId::from_bytes(b"prefix"));
        assert_eq!(single.chunks[0].hash, single.hash);

        let mut incomplete = Ingest::new(blob, dataset, 32)?;
        incomplete.feed(b"partial")?;
        assert!(incomplete.finish().is_err());
        Ok(())
    }
}
