use super::*;
use contracts::BlobPort;
use std::{
    io::{Read, Seek, SeekFrom, Write},
    sync::{Arc, atomic::Ordering},
};

#[test]
fn frozen_small_shared_context_and_batched_refresh_preserve_leases_and_reject_corrupt_bytes()
-> Result<()> {
    // 1. Compressibility screening skips uniform noise and keeps text/repeated words.
    let mut noise = vec![0; 64 * 1024];
    blake3::Hasher::new()
        .update(b"native compression probe")
        .finalize_xof()
        .fill(&mut noise);
    assert!(!super::super::compressibility::should_try(&noise));
    assert!(super::super::compressibility::should_try(
        &b"level=info status=200 request_id=abc123\n".repeat(2048)
    ));
    assert!(super::super::compressibility::should_try(
        &noise[..256].repeat(256)
    ));
    assert!(super::super::compressibility::should_try(b"small payload"));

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

    // 2. Frozen small uploads retain verified SharedRaw slices & body lease, then reuse hits.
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
                panic!("incompressible chunk should keep SharedRaw");
            };
            assert_eq!(fc.hash, bc.hash);
            assert_eq!(slice.as_ptr(), raw[at..end].as_ptr());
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

    // Frozen reuse + batched refresh hit vs mutated-byte Corruption detection.
    let reused = blob.encode_frozen_small(dataset, &Bytes::from(body))?;
    assert!(
        reused
            .chunks
            .iter()
            .all(|c| c.payload.is_none() && c.verified.is_some())
    );
    assert!(reused.body_backing.is_none());
    let compressed = blob.encode_frozen_small(dataset, &Bytes::from(vec![7; MAX_SMALL_BYTES]))?;
    assert!(compressed.body_backing.is_none());
    assert!(compressed.payload_frames().map(|b| b.len()).sum::<usize>() < MAX_SMALL_BYTES);
    drop((reused, compressed));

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

    // 3. Request-local shared context emits identical frames, rejects invalid batches before
    //    codec creation, and cleans up all leases on disk corruption.
    let mut first = vec![0; 65536];
    blake3::Hasher::new()
        .update(b"request-local-raw-codec-test")
        .finalize_xof()
        .fill(&mut first);
    let expected_first = first.clone();
    let second = vec![8; 16384];
    let baseline = store.budget_stats().used_bytes;
    let count = super::super::encoded::created_contexts();
    let independent = [
        blob.encode_small(dataset, &first)?,
        blob.encode_small(dataset, &second)?,
    ];
    assert_eq!(super::super::encoded::created_contexts() - count, 2);
    let count = super::super::encoded::created_contexts();
    let shared = blob.encode_many_small(dataset, &[&first, &second])?;
    assert_eq!(super::super::encoded::created_contexts() - count, 1);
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

    let count = super::super::encoded::created_contexts();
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
    assert_eq!(super::super::encoded::created_contexts(), count);

    let mut manifest = blob.manifest(&receipts[1])?;
    let chunk = manifest.next_chunk()?.unwrap();
    let locator = manifest.locator(chunk.handle)?;
    drop(manifest);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    let offset = volume::format::physical(locator.address)? + u64::from(locator.stored_bytes) - 1;
    file.seek(SeekFrom::Start(offset))?;
    let mut byte = [0];
    file.read_exact(&mut byte)?;
    byte[0] ^= 128;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&byte)?;
    file.sync_all()?;
    drop(file);
    let baseline = store.budget_stats().used_bytes;
    let generation = store.generation()?;
    assert!(matches!(
        blob.encode_many_small(dataset, &[&vec![9; 65536], &second]),
        Err(Error::Corruption(_))
    ));
    assert_eq!(store.budget_stats().used_bytes, baseline);
    assert_eq!(store.generation()?, generation);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(blob.inner.active.load(Ordering::Acquire), 0);
    Ok(())
}
