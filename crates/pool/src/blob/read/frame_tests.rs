use super::*;
use crate::test_support::{CollectingSink, pattern_bytes};
use bytes::Bytes;
use contracts::{
    BlobPort,
    frames::{FrameCredit, FrameSink},
};
use std::sync::Arc;

#[derive(Default)]
struct Sink {
    hash: blake3::Hasher,
    total: usize,
    last: Option<Bytes>,
    copies: usize,
}
impl FrameSink for Sink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: Bytes) -> Result<()> {
        self.hash.update(&bytes);
        self.total += bytes.len();
        self.last = Some(bytes);
        Ok(())
    }
    fn push_copy(&mut self, c: FrameCredit, b: &[u8]) -> Result<()> {
        self.copies += 1;
        self.push(c, Bytes::copy_from_slice(b))
    }
}

fn fixture_with_views(
    max_read_views: usize,
) -> (tempfile::TempDir, Arc<volume::Store>, NativeBlob) {
    let dir = tempfile::tempdir().unwrap();
    let group =
        volume::device::Group::create_image(dir.path().join("frames.img"), 256 << 20).unwrap();
    let store = Arc::new(
        volume::Store::new(
            group,
            volume::Limits {
                cache_bytes: 0,
                max_read_views,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let blob = NativeBlob::initialize(store.clone()).unwrap();
    (dir, store, blob)
}

#[test]
fn owned_and_pinned_frames_retain_views_loans_and_reuse_buffers_until_drop() {
    {
        let (_dir, store, blob) = fixture_with_views(1);
        let bytes = vec![3; 200000];
        let receipt = blob
            .prepare(DatasetId(7), OperationId(80), &mut bytes.as_slice())
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        store
            .transaction(|tx| tx.delete(&keys::stage(receipt.dataset_id, receipt.operation_id)))
            .unwrap();
        assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
        let before = store.budget_stats().used_bytes;
        let mut output = Vec::new();
        blob.read_range_at(&snapshot, &receipt, 65530, 70283, &mut output)
            .unwrap();
        assert_eq!(
            (
                output,
                store.activity().read_views,
                store.budget_stats().used_bytes
            ),
            (bytes[65530..65530 + 70283].to_vec(), 1, before)
        );
        drop(snapshot);
        assert!(matches!(
            blob.range(&receipt, 0, 1, &mut Vec::new()),
            Err(Error::NotFound)
        ));
    }

    {
        let (_dir, store, blob) = fixture_with_views(2);
        let bytes = vec![4; 200000];
        let receipt = blob
            .prepare(DatasetId(7), OperationId(81), &mut bytes.as_slice())
            .unwrap();
        let (snapshot, memory, logical, digest) = (
            store.snapshot().unwrap(),
            store.reserve_memory(1024).unwrap(),
            receipt.logical_bytes,
            receipt.content_hash.0,
        );
        let body = Arc::new(blob)
            .pinned_body(snapshot, receipt, memory, true)
            .unwrap();
        assert!(store.drain(std::time::Duration::from_millis(5)).is_err());
        assert!(matches!(
            store.reserve_memory(4096),
            Err(Error::ResourceExhausted(_))
        ));
        let mut sink = Sink::default();
        body.frames(0, logical, &mut sink).unwrap();
        assert_eq!(
            (
                sink.total,
                *sink.hash.finalize().as_bytes(),
                sink.copies,
                store.activity().read_views
            ),
            (bytes.len(), digest, 0, 1)
        );
        drop(sink);
        assert_eq!(store.activity().read_views, 0);
        store.drain(std::time::Duration::from_secs(1)).unwrap();
    }

    let (_dir, store, blob) = fixture_with_views(volume::Limits::default().max_read_views);
    for (op, bytes) in [(1, vec![3; 400000]), (2, pattern_bytes(400000, 11))] {
        let receipt = blob
            .prepare(DatasetId(7), OperationId(op), &mut &bytes[..])
            .unwrap();
        for (offset, length) in [(0, bytes.len()), (12345, 1), (65530, 177777)] {
            let before = store.budget_stats().used_bytes;
            let mut sink = Sink::default();
            blob.range_frames(&receipt, offset as u64, length as u64, &mut sink)
                .unwrap();
            assert_eq!(
                (sink.total, *sink.hash.finalize().as_bytes(), sink.copies),
                (
                    length,
                    ChunkId::from_bytes(&bytes[offset..offset + length]).0,
                    0
                )
            );
            assert!(
                blob.frame_read_stats().live_chunk_loans == 1
                    && store.budget_stats().used_bytes >= before + READ_BYTES
                    && store.activity().read_views == 1
            );
            let slice = sink.last.take().unwrap().slice(..1);
            drop(sink);
            assert_eq!(blob.frame_read_stats().live_chunk_loans, 1);
            drop(slice);
            assert_eq!(
                (
                    blob.frame_read_stats().live_chunk_loans,
                    store.budget_stats().used_bytes,
                    store.activity().read_views
                ),
                (0, before, 0)
            );
        }

        let mut cursor = blob.manifest(&receipt).unwrap();
        let item = cursor.next_chunk().unwrap().unwrap();
        let locator = cursor.locator(item.handle).unwrap();
        let scope = owned::Scope::new(
            store.reserve_memory(READ_BYTES).unwrap(),
            cursor.export.snapshot().try_clone().unwrap(),
            blob.inner.frame_reads.clone(),
        );
        let _producer = owned::Producer(scope.clone());
        let mut reader = owned::Reader::default();
        let first = reader
            .read(cursor.export.snapshot(), locator, scope.acquire())
            .unwrap();
        let (ptr, expected) = (first.as_ptr(), first.to_vec());
        drop(first);
        let second = reader
            .read(cursor.export.snapshot(), locator, scope.acquire())
            .unwrap();
        assert_eq!((second.as_ptr(), &second[..]), (ptr, expected.as_slice()));
    }
    assert!(blob.frame_read_stats().peak_chunk_loans <= 2);

    let raw = vec![7; 200000];
    let mut tx = store.begin_write().unwrap();
    let address = tx.append_bytes(&raw).unwrap();
    tx.commit().unwrap();
    let snapshot = store.snapshot().unwrap();
    let location = Locator {
        dataset_id: DatasetId(1),
        handle: 1,
        address,
        stored_bytes: raw.len() as u32,
        logical_bytes: raw.len() as u32,
        codec: compression::RAW,
        hash: ChunkId::from_bytes(&raw),
    };
    let (mut cr, mut ptr, mut growths) = (ChunkReader::default(), None, 0);
    for _ in 0..8 {
        let cap = cr.encoded.capacity();
        let out = cr.read(&snapshot, location).unwrap();
        assert_eq!(out, raw);
        assert_eq!(ptr.get_or_insert(out.as_ptr()), &out.as_ptr());
        growths += usize::from(cap != cr.encoded.capacity());
        assert!(cr.encoded.capacity() <= ::blob::chunking::MAX_BYTES);
    }
    assert_eq!(growths, 1);
    let mut corrupt = location;
    corrupt.hash = ChunkId([0; 32]);
    assert!(cr.read(&snapshot, corrupt).is_err());
}

#[test]
fn frame_receipt_or_terminal_mismatch_and_canceled_sink_withhold_final_chunk_and_release_loans() {
    struct Closed;
    impl FrameSink for Closed {
        fn frame_bytes(&self) -> usize {
            65536
        }
        fn reserve_credit(&mut self) -> Result<FrameCredit> {
            Ok(Box::new(()))
        }
        fn push(&mut self, _: FrameCredit, _: Bytes) -> Result<()> {
            Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            )))
        }
    }

    let (_dir, store, blob) = fixture_with_views(volume::Limits::default().max_read_views);

    let single = vec![23; 4096];
    let mut single_receipt = blob
        .prepare(DatasetId(7), OperationId(25), &mut single.as_slice())
        .unwrap();
    let key = keys::stage(single_receipt.dataset_id, single_receipt.operation_id);
    let mut stage = Stage::decode(store.get(&key).unwrap().unwrap().as_ref()).unwrap();
    assert_eq!(stage.chunks, 1);
    stage.hash = ChunkId::from_bytes(b"wrong receipt digest");
    single_receipt.content_hash = stage.hash;
    store
        .transaction(|tx| tx.put(&key, &stage.encode()))
        .unwrap();
    let mut sink = CollectingSink::default();
    assert!(
        matches!(blob.range_frames(&single_receipt, 0, single_receipt.logical_bytes, &mut sink), Err(Error::Corruption(m)) if m == "native object digest or Manifest terminal mismatch")
    );
    assert!(sink.0.is_empty());
    let mut copied = Vec::new();
    assert!(
        matches!(blob.range(&single_receipt, 0, single_receipt.logical_bytes, &mut copied), Err(Error::Corruption(m)) if m == "native object digest or Manifest terminal mismatch")
    );
    assert_eq!(copied, single);
    blob.range_frames(&single_receipt, 0, 0, &mut sink).unwrap();
    blob.range_frames(&single_receipt, 7, 3, &mut sink).unwrap();
    assert_eq!(sink.0.len(), 3);
    drop(sink);

    let multi = vec![7; 100000];
    let mut receipt = blob
        .prepare(DatasetId(7), OperationId(3), &mut &multi[..])
        .unwrap();
    let key = keys::stage(receipt.dataset_id, receipt.operation_id);
    let mut stage = Stage::decode(store.get(&key).unwrap().unwrap().as_ref()).unwrap();
    stage.hash = ChunkId([0; 32]);
    receipt.content_hash = stage.hash;
    store
        .transaction(|tx| tx.put(&key, &stage.encode()))
        .unwrap();
    let mut sink = CollectingSink::default();
    assert!(
        blob.range_frames(&receipt, 0, receipt.logical_bytes, &mut sink)
            .is_err()
            && sink.0.len() < multi.len()
    );
    drop(sink);
    assert_eq!(blob.frame_read_stats().live_chunk_loans, 0);

    stage.hash = ChunkId::from_bytes(&multi);
    receipt.content_hash = stage.hash;
    store
        .transaction(|tx| {
            tx.put(&key, &stage.encode())?;
            tx.put(
                &keys::manifest(
                    receipt.dataset_id,
                    receipt.operation_id,
                    receipt.logical_bytes,
                ),
                &Block::encode(&[format::Item {
                    handle: 1,
                    length: 1,
                }])?,
            )
        })
        .unwrap();
    let mut sink = CollectingSink::default();
    assert!(
        blob.range_frames(&receipt, 0, receipt.logical_bytes, &mut sink)
            .is_err()
            && sink.0.len() < multi.len()
    );
    drop(sink);

    let cancel_receipt = blob
        .prepare(
            DatasetId(7),
            OperationId(8),
            &mut vec![5; 400000].as_slice(),
        )
        .unwrap();
    let before = store.budget_stats().used_bytes;
    assert!(
        blob.range_frames(
            &cancel_receipt,
            0,
            cancel_receipt.logical_bytes,
            &mut Closed
        )
        .is_err()
    );
    assert_eq!(
        (
            blob.frame_read_stats().live_chunk_loans,
            store.activity().read_views,
            store.budget_stats().used_bytes
        ),
        (0, 0, before)
    );
}
