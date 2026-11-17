use super::*;
use bytes::Bytes;
use contracts::{
    BlobPort,
    frames::{FrameCredit, FrameSink},
};
use std::sync::Arc;
struct Sink {
    hash: blake3::Hasher,
    total: usize,
    last: Option<Bytes>,
    copies: usize,
}
impl Default for Sink {
    fn default() -> Self {
        Self {
            hash: blake3::Hasher::new(),
            total: 0,
            last: None,
            copies: 0,
        }
    }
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
fn fixture() -> (tempfile::TempDir, Arc<volume::Store>, NativeBlob) {
    let dir = tempfile::tempdir().unwrap();
    let group =
        volume::device::Group::create_image(dir.path().join("frames.img"), 256 * 1024 * 1024)
            .unwrap();
    let store = Arc::new(
        volume::Store::new(
            group,
            volume::Limits {
                cache_bytes: 0,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let blob = NativeBlob::initialize(store.clone()).unwrap();
    (dir, store, blob)
}
#[test]
fn owned_frames_cover_compressed_raw_ranges_and_retain_snapshot_budget_through_last_clone() {
    let (_dir, store, blob) = fixture();
    for (operation, bytes) in [
        (1, vec![3; 800000]),
        (
            2,
            (0..800000u64)
                .flat_map(|n| blake3::hash(&n.to_be_bytes()).as_bytes().to_vec())
                .take(800000)
                .collect(),
        ),
    ] {
        let receipt = blob
            .prepare(DatasetId(7), OperationId(operation), &mut &bytes[..])
            .unwrap();
        for (offset, length) in [(0, bytes.len()), (12345, 1), (65530, 177777)] {
            let before = store.budget_stats().used_bytes;
            let mut sink = Sink::default();
            blob.range_frames(&receipt, offset as u64, length as u64, &mut sink)
                .unwrap();
            assert_eq!(sink.total, length);
            assert_eq!(
                *sink.hash.finalize().as_bytes(),
                ChunkId::from_bytes(&bytes[offset..offset + length]).0
            );
            assert_eq!(sink.copies, 0);
            assert_eq!(blob.frame_read_stats().live_chunk_loans, 1);
            assert!(store.budget_stats().used_bytes >= before + READ_BYTES);
            assert_eq!(store.activity().read_views, 1);
            let retained = sink.last.take().unwrap();
            let slice = retained.slice(..1);
            drop(retained);
            drop(sink);
            assert_eq!(blob.frame_read_stats().live_chunk_loans, 1);
            drop(slice);
            assert_eq!(blob.frame_read_stats().live_chunk_loans, 0);
            assert_eq!(store.budget_stats().used_bytes, before);
            assert_eq!(store.activity().read_views, 0);
        }
    }
    assert!(blob.frame_read_stats().peak_chunk_loans <= 2);
}
#[test]
fn valid_chunks_do_not_release_final_chunk_when_whole_hash_or_terminal_is_wrong() {
    let (_dir, store, blob) = fixture();
    let bytes = vec![7; 100000];
    let mut receipt = blob
        .prepare(DatasetId(7), OperationId(3), &mut &bytes[..])
        .unwrap();
    let key = keys::stage(receipt.dataset_id, receipt.operation_id);
    let mut stage = Stage::decode(store.get(&key).unwrap().unwrap().as_ref()).unwrap();
    stage.hash = ChunkId([0; 32]);
    receipt.content_hash = stage.hash;
    store
        .transaction(|tx| tx.put(&key, &stage.encode()))
        .unwrap();
    let mut sink = Sink::default();
    assert!(
        blob.range_frames(&receipt, 0, receipt.logical_bytes, &mut sink)
            .is_err()
    );
    assert!(sink.total < bytes.len());
    drop(sink);
    assert_eq!(blob.frame_read_stats().live_chunk_loans, 0);
    stage.hash = ChunkId::from_bytes(&bytes);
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
    let mut sink = Sink::default();
    assert!(
        blob.range_frames(&receipt, 0, receipt.logical_bytes, &mut sink)
            .is_err()
    );
    assert!(sink.total < bytes.len());
}
#[test]
fn canceled_owned_read_releases_all_loans_and_snapshot_admission() {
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
                "closed test consumer",
            )))
        }
    }
    let (_dir, store, blob) = fixture();
    let bytes = vec![5; 800000];
    let receipt = blob
        .prepare(DatasetId(7), OperationId(8), &mut &bytes[..])
        .unwrap();
    let before = store.budget_stats().used_bytes;
    assert!(
        blob.range_frames(&receipt, 0, receipt.logical_bytes, &mut Closed)
            .is_err()
    );
    assert_eq!(blob.frame_read_stats().live_chunk_loans, 0);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.budget_stats().used_bytes, before);
}
#[test]
fn raw_and_compressed_decode_transfer_the_existing_loan_allocation() {
    let (_dir, store, blob) = fixture();
    for (operation, bytes) in [
        (11, vec![8; 200000]),
        (12, {
            let mut bytes = vec![0; 200000];
            blake3::Hasher::new()
                .update(b"raw-owned-test")
                .finalize_xof()
                .fill(&mut bytes);
            bytes
        }),
    ] {
        let receipt = blob
            .prepare(DatasetId(7), OperationId(operation), &mut &bytes[..])
            .unwrap();
        let mut cursor = blob.manifest(&receipt).unwrap();
        let item = cursor.next_chunk().unwrap().unwrap();
        let locator = cursor.locator(item.handle).unwrap();
        let scope = owned::Scope::new(
            store.reserve_memory(READ_BYTES).unwrap(),
            cursor.export.snapshot().try_clone().unwrap(),
            blob.inner.frame_reads.clone(),
        );
        let _producer = owned::Producer(scope.clone());
        // First decode initializes this sole loan; the second decode must reuse its backing allocation.
        let mut reader = owned::Reader::default();
        let first = reader
            .read(cursor.export.snapshot(), locator, scope.acquire())
            .unwrap();
        let pointer = first.as_ptr();
        let expected = first.to_vec();
        drop(first);
        let second = reader
            .read(cursor.export.snapshot(), locator, scope.acquire())
            .unwrap();
        assert_eq!(second.as_ptr(), pointer);
        assert_eq!(&second[..], expected);
        drop(second);
    }
}
