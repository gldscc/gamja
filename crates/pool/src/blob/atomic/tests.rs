use super::*;
use contracts::BlobPort;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn frozen_small_shared_context_and_batched_refresh_preserve_leases_and_reject_corrupt_bytes()
-> Result<()> {
    let mut noise = vec![0; 64 * 1024];
    blake3::Hasher::new()
        .update(b"native compression probe")
        .finalize_xof()
        .fill(&mut noise);
    assert!(!replication::slab::should_try_compress(&noise));
    assert!(replication::slab::should_try_compress(
        &b"level=info status=200 request_id=abc123\n".repeat(2048)
    ));
    assert!(replication::slab::should_try_compress(
        &noise[..64].repeat(1024)
    ));
    assert!(replication::slab::should_try_compress(&[b'a'; 64]));

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits {
            cache_bytes: 0,
            ..Default::default()
        },
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let dataset = DatasetId(9);

    let baseline = store.budget_stats().used_bytes;
    let mut body = vec![0; MAX_SMALL_BYTES];
    blake3::Hasher::new()
        .update(b"owned raw upload")
        .finalize_xof()
        .fill(&mut body);
    let borrowed = blob.encode_small(dataset, &body)?;
    let reservation = store.reserve_memory(body.capacity())?;
    let frozen = contracts::puts::VerifiedBufferedPut::new(
        body.clone(),
        MAX_SMALL_BYTES,
        Box::new(reservation),
    )?
    .into_bytes();
    let frozen_ptr = frozen.as_ptr();
    assert_ne!(frozen_ptr, body.as_ptr());
    {
        let encoded = blob.encode_frozen_small(dataset, &frozen)?;
        assert_eq!(encoded.hash, borrowed.hash);
        let mut frames = encoded.payload_frames();
        let raw = frames.next().unwrap();
        assert_eq!((raw.as_ptr(), raw.len()), (frozen_ptr, MAX_SMALL_BYTES));
        assert!(frames.next().is_none());
        let mut at = 0;
        for (fc, bc) in encoded.chunks.iter().zip(&borrowed.chunks) {
            let end = at + fc.logical as usize;
            let Some(Payload::SharedRaw(slice)) = &fc.payload else {
                panic!("incompressible chunk should keep SharedRaw")
            };
            assert_eq!((fc.hash, slice.as_ptr()), (bc.hash, raw[at..end].as_ptr()));
            at = end;
        }
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + encoded._memory.bytes() + MAX_SMALL_BYTES
        );
    }
    let loan = frozen.slice(..1);
    drop(frozen);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + borrowed._memory.bytes() + MAX_SMALL_BYTES
    );
    drop(loan);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + borrowed._memory.bytes()
    );

    let mut hits = blob.encode_small(dataset, &body)?;
    let mut mismatch = blob.encode_small(dataset, &body)?;
    mismatch.chunks[0]
        .payload
        .as_mut()
        .unwrap()
        .owned_bytes_mut()[0] ^= 1;
    let mut tx = store.begin_write()?;
    blob.prepare_encoded_in(&mut tx, &borrowed)?;
    tx.commit()?;
    drop(borrowed);

    let reused = blob.encode_frozen_small(dataset, &Bytes::from(body))?;
    assert!(
        reused
            .chunks
            .iter()
            .all(|c| c.payload.is_none() && c.verified.is_some())
            && reused.body_backing.is_none()
    );
    let frozen_copy = Bytes::from(vec![7; MAX_SMALL_BYTES]);
    let zero_copy = blob.encode_frozen_small(dataset, &frozen_copy)?;
    assert!(
        zero_copy.body_backing.is_some()
            && zero_copy.payload_frames().map(|b| b.len()).sum::<usize>() == MAX_SMALL_BYTES
            && zero_copy
                .chunks
                .iter()
                .all(|c| matches!(c.payload, Some(Payload::SharedRaw(_))))
    );
    drop((reused, zero_copy, frozen_copy));

    blob.refresh_encoded(std::slice::from_mut(&mut hits))?;
    assert!(
        hits.chunks
            .iter()
            .all(|c| c.verified.is_some() && c.payload.is_none())
    );
    assert!(matches!(
        blob.refresh_encoded(std::slice::from_mut(&mut mismatch)),
        Err(Error::Corruption(_))
    ));
    drop((hits, mismatch));

    let mut first = vec![0; 65536];
    blake3::Hasher::new()
        .update(b"request-local-raw-codec-test")
        .finalize_xof()
        .fill(&mut first);
    let expected_first = first.clone();
    let second = vec![8; 16384];
    let baseline = store.budget_stats().used_bytes;
    let independent = [
        blob.encode_small(dataset, &first)?,
        blob.encode_small(dataset, &second)?,
    ];
    let shared = blob.encode_many_small(dataset, &[&first, &second])?;
    for (a, b) in independent.iter().zip(&shared) {
        assert_eq!((a.hash, a.logical), (b.hash, b.logical));
        for (ac, bc) in a.chunks.iter().zip(&b.chunks) {
            let (ap, bp) = (ac.payload.as_ref().unwrap(), bc.payload.as_ref().unwrap());
            assert_eq!((ap.codec(), ap.as_slice()), (bp.codec(), bp.as_slice()));
        }
    }
    drop(independent);
    first.fill(0);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + shared.iter().map(|b| b._memory.bytes()).sum::<usize>()
    );
    let mut tx = store.begin_write()?;
    let receipts = blob.prepare_many_encoded_in(&mut tx, &[&shared[0], &shared[1]])?;
    tx.commit()?;
    drop(shared);
    for (receipt, expected) in receipts.iter().zip([&expected_first, &second]) {
        let mut actual = Vec::new();
        blob.read_range(receipt, 0, receipt.logical_bytes, &mut actual)?;
        assert_eq!(&actual, expected);
    }

    let oversized = vec![0; MAX_SMALL_BYTES + 1];
    assert!(matches!(
        blob.encode_many_small(dataset, &[&oversized]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(
        blob.encode_many_small(dataset, &[&b""[..]; MAX_ATOMIC_BLOBS + 1])
            .is_err()
    );
    assert!(
        blob.encode_many_small(dataset, &[&oversized[..MAX_SMALL_BYTES]; 3])
            .is_err()
    );

    let mut manifest = blob.manifest(&receipts[1])?;
    let (_, ptr) = manifest.next_extent()?.unwrap();
    let ptr = ptr.unwrap();
    drop(manifest);
    assert_eq!(ptr.raw_len as usize, second.len());
    let mut corrupt = blob.encode_small(dataset, &second)?;
    corrupt.chunks[0].logical += 1;
    let (baseline, generation) = (store.budget_stats().used_bytes, store.generation()?);
    assert!(matches!(
        blob.refresh_encoded(std::slice::from_mut(&mut corrupt)),
        Err(Error::Corruption(_))
    ));
    assert_eq!(
        (
            store.budget_stats().used_bytes,
            store.generation()?,
            store.activity().read_views,
            blob.inner.active.load(Ordering::Acquire)
        ),
        (baseline, generation, 0, 0)
    );
    Ok(())
}

#[test]
fn pin_extent_dedup_hit_performs_zero_slab_reads_and_survives_first_delete() -> Result<()> {
    struct CountingReadSlab {
        inner: Arc<dyn SlabPort>,
        reads: Arc<AtomicUsize>,
    }
    impl SlabPort for CountingReadSlab {
        fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> {
            self.inner.put_chunk(raw)
        }
        fn put_chunks(
            &self,
            chunks: &[(&[u8], model::cdc::SuperFeatureSketch)],
        ) -> Result<Vec<ExtentPtr>> {
            self.inner.put_chunks(chunks)
        }
        fn put_stream_fastcdc(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
            self.inner.put_stream_fastcdc(input)
        }
        fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
            self.inner.put_aligned_frame(raw, frame_bytes)
        }
        fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            self.inner.pin_extent(ptr)
        }
        fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.get_extent(ptr)
        }
        fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            self.reads.fetch_add(ptrs.len(), Ordering::Relaxed);
            self.inner.get_extents_parallel(ptrs)
        }
        fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
            self.inner.release_extent(ptr)
        }
        fn compact_eligible_slabs(&self) -> Result<contracts::slab::SlabCompactReport> {
            self.inner.compact_eligible_slabs()
        }
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("dedup_pin.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let reads = Arc::new(AtomicUsize::new(0));
    let counting_slab: Arc<dyn SlabPort> = Arc::new(CountingReadSlab {
        inner: base.slab().clone(),
        reads: reads.clone(),
    });
    let blob = NativeBlob::open_with_slab(store.clone(), counting_slab, base.fabric().cloned())?;

    let dataset = DatasetId(12);
    let mut payload = vec![0u8; 96 * 1024];
    blake3::Hasher::new()
        .update(b"sf19-zero-read-pin")
        .finalize_xof()
        .fill(&mut payload);

    let first = blob.encode_small(dataset, &payload)?;
    let mut tx1 = store.begin_write()?;
    let receipt1 = blob.prepare_encoded_in(&mut tx1, &first)?;
    tx1.commit()?;

    let mut second = blob.encode_small(dataset, &payload)?;
    assert!(second.chunks.iter().all(|c| c.verified.is_some()));
    blob.refresh_encoded(std::slice::from_mut(&mut second))?;
    let reads_before = reads.load(Ordering::Relaxed);
    let _guard = blob.materialize_encoded(&mut second)?;
    let mut tx2 = store.begin_write()?;
    let receipt2 = blob.prepare_encoded_in(&mut tx2, &second)?;
    tx2.commit()?;
    _guard.disarm();
    assert_eq!(reads.load(Ordering::Relaxed), reads_before);

    let mut cursor = blob.manifest(&receipt1)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        blob.slab().release_extent(&ptr.unwrap())?;
    }
    drop(cursor);

    let mut actual = Vec::new();
    blob.read_range(&receipt2, 0, payload.len() as u64, &mut actual)?;
    assert_eq!(actual, payload);
    Ok(())
}
