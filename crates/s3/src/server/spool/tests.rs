use super::{write::BodyHashes, *};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::sync::atomic::Ordering;

#[test]
fn quota_release_saturates_at_zero_instead_of_underflow() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Quota::open(dir.path(), 1_000).unwrap();

    quota.reserve(100).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 100);

    quota.release(500);
    assert_eq!(quota.used.load(Ordering::Acquire), 0);

    // Subsequent reserve up to full limit must succeed instead of failing with SlowDown.
    quota.reserve(1_000).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 1_000);
}

#[test]
fn quota_remove_handles_missing_and_concurrent_deleted_file_without_double_release() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Quota::open(dir.path(), 1_000).unwrap();

    let file_a = dir.path().join("part-a.bin");
    let file_b = dir.path().join("part-b.bin");

    quota.reserve(200).unwrap();
    fs::write(&file_a, vec![b'a'; 200]).unwrap();

    quota.reserve(100).unwrap();
    fs::write(&file_b, vec![b'b'; 100]).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 300);

    // First remove deletes file A and releases its 200 bytes.
    quota.remove(&file_a).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 100);

    // Removing the missing file again must succeed without releasing 200 bytes a second time.
    quota.remove(&file_a).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 100);

    // Removing a file already deleted by a concurrent cleanup must return Ok(())
    // without double-releasing or eroding file B's 100 bytes.
    let file_c = dir.path().join("part-c.bin");
    quota.reserve(200).unwrap();
    fs::write(&file_c, vec![b'c'; 200]).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 300);
    fs::remove_file(&file_c).unwrap();
    quota.release(200);
    quota.remove(&file_c).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 100);

    quota.remove(&file_b).unwrap();
    assert_eq!(quota.used.load(Ordering::Acquire), 0);

    // Concurrent removals of the same file must return Ok(()) without u64::MAX underflow
    // and leave the full quota reservable afterwards.
    let race_file = dir.path().join("race.bin");
    for _ in 0..20 {
        quota.reserve(200).unwrap();
        fs::write(&race_file, vec![b'x'; 200]).unwrap();

        std::thread::scope(|scope| {
            let first = scope.spawn(|| quota.remove(&race_file));
            let second = scope.spawn(|| quota.remove(&race_file));
            first.join().unwrap().unwrap();
            second.join().unwrap().unwrap();
        });

        assert_eq!(quota.used.load(Ordering::Acquire), 0);
    }
    quota.reserve(1_000).unwrap();
}

#[tokio::test]
async fn body_hashes_preserve_contracts_and_skip_unrequested_extra_checksums() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(Quota::open(dir.path(), 1_000_000).unwrap());
    let queue = crate::server::md5_batch::Queue::default();
    let payload = b"gamja-s3-spool-checksum-contract";

    // 1. Unrequested CRC32C/CRC64NVME + wire SigV4 SHA-256 skips SHA-256 hashing & extra hashers.
    let wire_digest = [0x42u8; 32];
    let headers = http::HeaderMap::new();
    let mut hashes = BodyHashes::new(&headers, Some(wire_digest), None);
    assert!(hashes.additional.is_none());
    hashes
        .update(payload, &queue, async { Ok(()) })
        .await
        .unwrap();
    let mut spool = Spool::empty(quota.clone());
    hashes.finish(&mut spool).unwrap();
    assert_eq!(spool.md5, <[u8; 16]>::from(Md5::digest(payload)));
    assert_eq!(spool.sha256, wire_digest);
    assert_eq!(spool.crc32, crc32fast::hash(payload));
    assert!(spool.crc32c.is_none());
    assert!(spool.crc64nvme.is_none());

    // 2. Requested CRC32C/CRC64NVME and non-wire SHA-256 compute all requested digests.
    let mut req_headers = http::HeaderMap::new();
    req_headers.insert("x-amz-trailer", "x-amz-checksum-crc32c".parse().unwrap());
    req_headers.insert("x-amz-checksum-algorithm", "CRC64NVME".parse().unwrap());
    let mut hashes = BodyHashes::new(&req_headers, None, None);
    assert!(hashes.additional.is_some());
    hashes
        .update(&payload[..10], &queue, async { Ok(()) })
        .await
        .unwrap();
    hashes
        .update(&payload[10..], &queue, async { Ok(()) })
        .await
        .unwrap();
    let mut spool = Spool::empty(quota);
    hashes.finish(&mut spool).unwrap();
    assert_eq!(spool.md5, <[u8; 16]>::from(Md5::digest(payload)));
    assert_eq!(spool.sha256, <[u8; 32]>::from(Sha256::digest(payload)));
    assert_eq!(spool.crc32, crc32fast::hash(payload));
    assert!(spool.crc32c.is_some());
    assert!(spool.crc64nvme.is_some());
}

#[test]
fn put_buffer_pre_reserves_exact_capacity_without_reallocation() {
    let len = 64 * 1024;
    let mut buf = PutBuffer::with_capacity(len, PutMemory::Generic(Box::new(()))).unwrap();
    assert_eq!(buf.data.capacity(), len);
    let initial_ptr = buf.data.as_ptr();
    for _ in 0..64 {
        buf.data.extend_from_slice(&[0xAB; 1024]);
    }
    assert_eq!(buf.data.len(), len);
    assert_eq!(buf.data.capacity(), len);
    assert_eq!(buf.data.as_ptr(), initial_ptr);
}
