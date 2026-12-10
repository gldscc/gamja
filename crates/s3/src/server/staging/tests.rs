use parking_lot::Mutex;
use std::{
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use contracts::{
    ObjectService,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedPut},
};
use md5::{Digest, Md5};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use s3s::dto::StreamingBlob;
use sha2::Sha256;

use super::{hashes::BodyHashes, *};
use crate::{Config, Gateway};

fn blob_from_chunks(chunks: Vec<&'static [u8]>) -> StreamingBlob {
    let stream = futures_util::stream::iter(
        chunks
            .into_iter()
            .map(|chunk| Ok::<Bytes, std::io::Error>(Bytes::from_static(chunk))),
    );
    StreamingBlob::wrap(stream)
}

fn temp_file_count(dir: &Path) -> usize {
    let tmp = dir.join("temporary");
    if !tmp.exists() {
        return 0;
    }
    std::fs::read_dir(tmp)
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_file())
        .count()
}

struct Lease {
    used: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn memory_reserve_tracker(
    fail_len: Option<usize>,
) -> (Arc<AtomicU64>, Arc<AtomicUsize>, Arc<crate::MemoryReserve>) {
    let used = Arc::new(AtomicU64::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let u = used.clone();
    let c = calls.clone();
    let reserve: Arc<crate::MemoryReserve> = Arc::new(move |bytes| {
        c.fetch_add(1, Ordering::AcqRel);
        if fail_len == Some(bytes) {
            return Err(Error::ResourceExhausted("test memory exhausted".into()));
        }
        u.fetch_add(bytes as u64, Ordering::AcqRel);
        Ok(Box::new(Lease {
            used: u.clone(),
            bytes: bytes as u64,
        }))
    });
    (used, calls, reserve)
}

fn test_config(_dir: &Path) -> Config {
    let mut cfg = Config::new(
        crate::test_support::in_memory_persistent_state(),
        crate::test_support::StaticBucketDirectory::new([("bucket", DatasetId(1))]),
    );
    cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
        "key", "secret",
    ));
    cfg.limits.max_object_bytes = 2 << 20;
    cfg.limits.max_spool_bytes = 4 << 20;
    cfg
}

#[derive(Default)]
struct StubStorage {
    prepared_data: Arc<Mutex<Vec<u8>>>,
    enable_prepare: bool,
    range_data: Vec<u8>,
}

struct CapturePrepare(Arc<Mutex<Vec<u8>>>);

impl PreparingPut for CapturePrepare {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            self.0.lock().extend_from_slice(bytes);
            Ok(())
        })
    }

    fn publish<'a>(
        self: Box<Self>,
        _: VerifiedPut,
        _: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        Box::pin(async { Err(Error::InvalidArgument("unused in staging unit test".into())) })
    }
}

impl ObjectService for StubStorage {
    fn prepare_put(
        self: Arc<Self>,
        _: DatasetId,
        _: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        if !self.enable_prepare || bytes == 0 {
            return Ok(None);
        }
        Ok(Some(PutPreparation::Ingest(Box::new(CapturePrepare(
            self.prepared_data.clone(),
        )))))
    }

    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }

    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        Err(Error::NotFound)
    }

    fn get_range(&self, _: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let end = off
            .checked_add(len)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let slice = self
            .range_data
            .get(off as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(slice)?;
        Ok(())
    }

    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Err(Error::NotFound)
    }

    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Err(Error::NotFound)
    }

    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
}

fn stub_object(len: u64) -> ObjectInfo {
    let receipt = model::PreparedReceipt {
        dataset_id: DatasetId(1),
        operation_id: model::OperationId(1),
        content_hash: model::ChunkId([0; 32]),
        logical_bytes: len,
    };
    ObjectInfo::from_blob(
        model::CommittedObject {
            dataset_id: DatasetId(1),
            key: "src".into(),
            generation: 1,
            receipt,
        },
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn quota_reserve_enforces_limit_with_used_and_release_saturates() {
    assert!(matches!(
        Quota::with_used(1_001, 1_000),
        Err(Error::ResourceExhausted(_))
    ));
    let q = Quota::with_used(200, 1_000).unwrap();
    assert_eq!(q.used(), 200);
    q.reserve(100).unwrap();
    assert_eq!(q.used(), 300);
    // Releasing in-flight bytes saturates inflight to 0 without touching durable bytes.
    q.release(500);
    assert_eq!(q.inflight(), 0);
    assert_eq!(q.durable(), 200);
    assert_eq!(q.used(), 200);
    // Releasing durable bytes saturates durable to 0 without touching inflight bytes.
    q.reserve(150).unwrap();
    q.release_durable(500);
    assert_eq!(q.durable(), 0);
    assert_eq!(q.inflight(), 150);
    q.release(150);
    assert_eq!(q.used(), 0);
    q.reserve(1_000).unwrap();
    assert!(q.reserve(1).is_err());
    q.release(1_000);
    assert_eq!(q.used(), 0);
}

#[tokio::test]
async fn body_hashes_and_put_buffer_preserve_contracts() {
    let quota = Arc::new(Quota::new(1_000_000));
    let queue = crate::server::md5_batch::Queue::default();
    let payload = b"gamja-s3-staging-checksum-contract";
    let wire = [0x42u8; 32];

    let mut h1 = BodyHashes::new(&http::HeaderMap::new(), Some(wire), None);
    assert!(h1.additional.is_none());
    h1.update(payload, &queue, async { Ok(()) }).await.unwrap();
    let mut s1 = StagedBody::empty(quota.clone());
    h1.finish(&mut s1).unwrap();
    assert_eq!(
        (s1.md5, s1.sha256, s1.crc32),
        (
            <[u8; 16]>::from(Md5::digest(payload)),
            wire,
            crc32fast::hash(payload)
        )
    );
    assert!(s1.crc32c.is_none() && s1.crc64nvme.is_none());

    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        contracts::headers::amz::TRAILER,
        contracts::headers::amz::CHECKSUM_CRC32C.parse().unwrap(),
    );
    hdrs.insert(
        contracts::headers::amz::CHECKSUM_ALGORITHM,
        "CRC64NVME".parse().unwrap(),
    );
    let mut h2 = BodyHashes::new(&hdrs, None, None);
    assert!(h2.additional.is_some());
    for part in [&payload[..10], &payload[10..]] {
        h2.update(part, &queue, async { Ok(()) }).await.unwrap();
    }
    let mut s2 = StagedBody::empty(quota);
    h2.finish(&mut s2).unwrap();
    assert_eq!(
        (s2.md5, s2.sha256, s2.crc32),
        (
            <[u8; 16]>::from(Md5::digest(payload)),
            <[u8; 32]>::from(Sha256::digest(payload)),
            crc32fast::hash(payload)
        )
    );
    assert!(s2.crc32c.is_some() && s2.crc64nvme.is_some());

    let len = 64 * 1024;
    let mut buf = PutBuffer::with_capacity(len, PutMemory::Generic(Box::new(()))).unwrap();
    let ptr = buf.data.as_ptr();
    for _ in 0..64 {
        buf.data.extend_from_slice(&[0xAB; 1024]);
    }
    assert_eq!(
        (buf.data.len(), buf.data.capacity(), buf.data.as_ptr()),
        (len, len, ptr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_put_uses_buffered_memory_reserve_and_falls_back_without_disk_spill() {
    let dir = tempfile::tempdir().unwrap();
    let (used, calls, reserve) = memory_reserve_tracker(Some(8));
    let mut cfg = test_config(dir.path());
    cfg.admission.memory_reserve = Some(reserve);
    let gw = Gateway::new(Arc::new(StubStorage::default()), cfg).unwrap();

    // 1. Bounded known-size PUT stages in memory with zero temp files.
    let payload = b"bounded-single-put-body";
    let mut staged = gw
        .receive_put(
            Some(blob_from_chunks(vec![&payload[..7], &payload[7..]])),
            &http::HeaderMap::new(),
            Some(payload.len() as i64),
            (DatasetId(1), "k1"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(used.load(Ordering::Acquire), payload.len() as u64);
    assert_eq!(gw.state.quota.used(), payload.len() as u64);
    assert_eq!(staged.md5, <[u8; 16]>::from(Md5::digest(payload)));
    assert_eq!(staged.sha256, <[u8; 32]>::from(Sha256::digest(payload)));
    assert_eq!(staged.crc32, crc32fast::hash(payload));
    let buf = staged.take_buffered().expect("expected in-memory buffer");
    assert_eq!(buf.as_slice(), payload);
    drop(buf);
    drop(staged);
    assert_eq!(used.load(Ordering::Acquire), 0);
    assert_eq!(gw.state.quota.used(), 0);

    // 2. Exhausted memory reservation falls back to bounded in-memory staging with 0 disk spill.
    let fallback = b"fallback";
    let staged = gw
        .receive_put(
            Some(blob_from_chunks(vec![fallback])),
            &http::HeaderMap::new(),
            Some(fallback.len() as i64),
            (DatasetId(1), "k2"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(used.load(Ordering::Acquire), 0);
    let mut read_back = Vec::new();
    staged
        .reader()
        .unwrap()
        .read_to_end(&mut read_back)
        .unwrap();
    assert_eq!(read_back, fallback);
    drop(staged);
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(gw.state.quota.used(), 0);

    // 3. Empty PUT avoids both memory reservation and disk spill.
    let before_calls = calls.load(Ordering::Acquire);
    let empty = gw
        .receive_put(
            Some(blob_from_chunks(vec![])),
            &http::HeaderMap::new(),
            Some(0),
            (DatasetId(1), "k3"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Acquire), before_calls);
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(empty.bytes, 0);
    drop(empty);

    // 4. Truncated buffered PUT rejects with IncompleteBody and releases all leases.
    let err = gw
        .receive_put(
            Some(blob_from_chunks(vec![b"short"])),
            &http::HeaderMap::new(),
            Some(16),
            (DatasetId(1), "k4"),
            None,
        )
        .await
        .err()
        .expect("expected IncompleteBody");
    assert_eq!(err.code(), &s3s::S3ErrorCode::IncompleteBody);
    assert_eq!(used.load(Ordering::Acquire), 0);
    assert_eq!(gw.state.quota.used(), 0);

    // 5. Payload exceeding declared Content-Length rejects with IncompleteBody without leaking.
    let err = gw
        .receive_put(
            Some(blob_from_chunks(vec![b"1234", b"56789"])),
            &http::HeaderMap::new(),
            Some(6),
            (DatasetId(1), "k5"),
            None,
        )
        .await
        .err()
        .expect("expected IncompleteBody for over-long stream");
    assert_eq!(err.code(), &s3s::S3ErrorCode::IncompleteBody);
    assert_eq!(used.load(Ordering::Acquire), 0);
    assert_eq!(gw.state.quota.used(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_put_streams_through_prepared_ingest_without_disk_spill() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StubStorage {
        prepared_data: Arc::default(),
        enable_prepare: true,
        range_data: Vec::new(),
    });
    let gw = Gateway::new(storage.clone(), test_config(dir.path())).unwrap();
    let payload = b"streaming-prepared-put-payload";
    let mut staged = gw
        .receive_put(
            Some(blob_from_chunks(vec![&payload[..10], &payload[10..]])),
            &http::HeaderMap::new(),
            Some(payload.len() as i64),
            (DatasetId(1), "prepared"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert!(staged.take_prepared().is_some());
    assert_eq!(*storage.prepared_data.lock(), payload);
    assert_eq!(staged.md5, <[u8; 16]>::from(Md5::digest(payload)));
    assert_eq!(staged.sha256, <[u8; 32]>::from(Sha256::digest(payload)));
    drop(staged);
    assert_eq!(gw.state.quota.used(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_part_and_stage_range_avoid_disk_spill_and_support_prepared_ingest() {
    let dir = tempfile::tempdir().unwrap();
    let (used, _, reserve) = memory_reserve_tracker(None);
    let source = b"copy-and-part-bounded-payload".to_vec();
    let storage = Arc::new(StubStorage {
        prepared_data: Arc::default(),
        enable_prepare: false,
        range_data: source.clone(),
    });
    let mut cfg = test_config(dir.path());
    cfg.admission.memory_reserve = Some(reserve);
    let gw = Gateway::new(storage, cfg).unwrap();

    // Bounded multipart part stages in memory without disk spill.
    let part_payload = b"multipart-part-in-memory";
    let mut part = gw
        .receive_part(
            Some(blob_from_chunks(vec![part_payload])),
            &http::HeaderMap::new(),
            Some(part_payload.len() as i64),
            (DatasetId(1), "data/u1/p1"),
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(used.load(Ordering::Acquire), part_payload.len() as u64);
    let buf = part.take_buffered().expect("expected buffered part");
    assert_eq!(buf.as_slice(), part_payload);
    drop(buf);
    drop(part);
    assert_eq!(used.load(Ordering::Acquire), 0);
    assert_eq!(gw.state.quota.used(), 0);

    // 0-byte copy uses Empty backing with zero temp files.
    let empty_copy = gw
        .stage_range_for_part(stub_object(0), 0, 0, DatasetId(1), "data/u1/p0".into())
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(empty_copy.bytes, 0);
    drop(empty_copy);

    // Bounded non-empty copy stages in memory under memory_reserve with inline hashes and zero temp files.
    let mut copy = gw
        .stage_range_for_part(
            stub_object(source.len() as u64),
            0,
            source.len() as u64,
            DatasetId(1),
            "data/u1/p2".into(),
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir.path()), 0);
    assert_eq!(used.load(Ordering::Acquire), source.len() as u64);
    assert_eq!(copy.md5, <[u8; 16]>::from(md5::Md5::digest(&source)));
    assert_eq!(copy.sha256, <[u8; 32]>::from(sha2::Sha256::digest(&source)));
    assert_eq!(copy.crc32, crc32fast::hash(&source));
    let buf = copy.take_buffered().expect("expected buffered copy");
    assert_eq!(buf.as_slice(), source.as_slice());
    drop(buf);
    drop(copy);
    assert_eq!(used.load(Ordering::Acquire), 0);
    assert_eq!(gw.state.quota.used(), 0);

    // Multipart receive_part routes through prepare_put(Ingest) when parts store supports it.
    let dir2 = tempfile::tempdir().unwrap();
    let parts_stub = Arc::new(StubStorage {
        prepared_data: Arc::default(),
        enable_prepare: true,
        range_data: Vec::new(),
    });
    let mut part_cfg = Config::new(
        crate::PersistentState {
            tables: crate::test_support::mem_tables(),
            parts: parts_stub.clone(),
        },
        crate::test_support::StaticBucketDirectory::new([("bucket", DatasetId(1))]),
    );
    part_cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
        "key", "secret",
    ));
    let part_gw = Gateway::new(parts_stub.clone(), part_cfg).unwrap();
    let streamed_part = b"multipart-part-via-prepare-put";
    let mut prepared_part = part_gw
        .receive_part(
            Some(blob_from_chunks(vec![
                &streamed_part[..10],
                &streamed_part[10..],
            ])),
            &http::HeaderMap::new(),
            Some(streamed_part.len() as i64),
            (DatasetId(1), "data/u1/p3"),
        )
        .await
        .unwrap();
    assert_eq!(temp_file_count(dir2.path()), 0);
    assert!(prepared_part.take_prepared().is_some());
    assert_eq!(*parts_stub.prepared_data.lock(), streamed_part);
    drop(prepared_part);
    assert_eq!(part_gw.state.quota.used(), 0);
}
