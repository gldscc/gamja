use super::*;
use crate::blob::format::ManifestId;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, OperationId};
use std::sync::Arc;

#[test]
fn cached_locator_still_checks_each_manifest_item_length() {
    let direct = Stage {
        kind: StageKind::Committed,
        merkle_digest: false,
        epoch: 7,
        logical: 100,
        chunks: 5,
        hash: ChunkId([9; 32]),
        shared: None,
    };
    let direct_bytes = direct.encode();
    assert_eq!(
        (direct_bytes.len(), &direct_bytes[..4]),
        (77, b"NBS2".as_slice())
    );
    assert_eq!(
        Stage::decode(&direct_bytes)
            .unwrap()
            .manifest_id(OperationId(31)),
        ManifestId(31)
    );
    let shared = Stage {
        shared: Some(ManifestId(31)),
        ..direct.clone()
    };
    let shared_bytes = shared.encode();
    assert_eq!(
        (shared_bytes.len(), &shared_bytes[..4]),
        (77, b"NBS2".as_slice())
    );
    assert_eq!(
        Stage::decode(&shared_bytes)
            .unwrap()
            .manifest_id(OperationId(88)),
        ManifestId(31)
    );
    let header = SharedManifest::from_stage(&direct);
    assert_eq!(
        (
            header.encode().len(),
            SharedManifest::decode(&header.encode()).unwrap()
        ),
        (49, header)
    );
    header.check_stage(&shared).unwrap();
    assert!(
        header
            .check_stage(&Stage {
                chunks: 6,
                ..direct.clone()
            })
            .is_err()
    );
    let mut bad_stage = shared_bytes.to_vec();
    bad_stage[4] = 0;
    assert!(
        Stage::decode(&bad_stage).is_err()
            && Stage::decode(&shared_bytes[..61]).is_err()
            && Stage::decode(&direct_bytes[..60]).is_err()
    );
    let mut bad_header = header.encode();
    bad_header[0] = 2;
    assert!(SharedManifest::decode(&bad_header).is_err());

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.path().join("cache"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = NativeBlob::initialize(store.clone()).unwrap();
    let (dataset, operation, body) = (DatasetId(7), OperationId(77), vec![7; 8192]);
    let original = blob.prepare(dataset, operation, &mut &body[..]).unwrap();
    let mut cursor = blob.manifest(&original).unwrap();
    let _item = cursor.next_chunk().unwrap().unwrap();
    assert!(cursor.next_chunk().unwrap().is_none());
    drop(cursor);

    let ptrs = store
        .get(&keys::manifest(dataset, operation, 0))
        .unwrap()
        .map(|b| Block::decode(&b).unwrap().ptrs)
        .unwrap();
    let base_ptr = ptrs[0];
    drop(ptrs);

    let mut stage = Stage::decode(
        &store
            .get(&keys::stage(dataset, operation))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    stage.logical = 4 * body.len() as u64 - 1;
    stage.chunks = 4;
    stage.hash = ChunkId::from_bytes(&vec![7; stage.logical as usize]);
    let receipt = stage.receipt(dataset, operation).unwrap();
    let mut corrupt_ptrs = vec![base_ptr; 4];
    corrupt_ptrs[1].raw_len -= 2;
    store
        .transaction(|tx| {
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
            tx.put(
                &keys::manifest(dataset, operation, 0),
                &Block::encode_extents(1, &corrupt_ptrs)?,
            )
        })
        .unwrap();

    let generation = store.generation().unwrap();
    let mut tx = store.begin_write().unwrap();
    let result = blob.clone_receipt_in(&mut tx, &receipt);
    assert!(matches!(result, Err(Error::Corruption(_))));
    tx.abort().unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    assert!(
        store
            .get(&keys::shared_manifest(dataset, operation.into()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn inline_clone_pins_extents_with_zero_slab_reads_and_survives_source_release() -> Result<()> {
    use bytes::Bytes;
    use contracts::slab::SlabPort;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("inline_clone"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let reads = Arc::new(AtomicUsize::new(0));
    let counting: Arc<dyn SlabPort> = Arc::new(CountingReadSlab {
        inner: base.slab().clone(),
        reads: reads.clone(),
    });
    let blob = NativeBlob::open_with_slab(store.clone(), counting, base.fabric().cloned())?;

    let dataset = DatasetId(15);
    let body = vec![42u8; 4096];
    let original = blob.prepare(dataset, OperationId(3), &mut &body[..])?;

    let reads_before = reads.load(Ordering::Relaxed);
    let mut tx = store.begin_write()?;
    let cloned = blob.clone_receipt_in(&mut tx, &original)?;
    tx.commit()?;
    assert_eq!(reads.load(Ordering::Relaxed), reads_before);

    let mut cursor = blob.manifest(&original)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        blob.slab().release_extent(&ptr.unwrap())?;
    }
    drop(cursor);

    let mut actual = Vec::new();
    blob.read_range(&cloned, 0, body.len() as u64, &mut actual)?;
    assert_eq!(actual, body);
    Ok(())
}
