use super::{write::BodyHashes, *};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::sync::atomic::Ordering;

#[test]
fn quota_release_saturates_and_remove_handles_missing_and_concurrent_races() {
    let dir = tempfile::tempdir().unwrap();
    let q = Quota::open(dir.path(), 1_000).unwrap();
    q.reserve(100).unwrap();
    q.release(500);
    assert_eq!(q.used.load(Ordering::Acquire), 0);
    q.reserve(1_000).unwrap();
    q.release(1_000);

    let (fa, fb, fc) = (
        dir.path().join("a"),
        dir.path().join("b"),
        dir.path().join("c"),
    );
    for (f, n, b) in [(&fa, 200u64, b'a'), (&fb, 100, b'b')] {
        q.reserve(n).unwrap();
        fs::write(f, vec![b; n as usize]).unwrap();
    }
    assert_eq!(q.used.load(Ordering::Acquire), 300);
    q.remove(&fa).unwrap();
    q.remove(&fa).unwrap();
    assert_eq!(q.used.load(Ordering::Acquire), 100);

    q.reserve(200).unwrap();
    fs::write(&fc, vec![b'c'; 200]).unwrap();
    fs::remove_file(&fc).unwrap();
    q.release(200);
    q.remove(&fc).unwrap();
    q.remove(&fb).unwrap();
    assert_eq!(q.used.load(Ordering::Acquire), 0);

    let race = dir.path().join("race.bin");
    for _ in 0..20 {
        q.reserve(200).unwrap();
        fs::write(&race, vec![b'x'; 200]).unwrap();
        std::thread::scope(|s| {
            let (a, b) = (s.spawn(|| q.remove(&race)), s.spawn(|| q.remove(&race)));
            a.join().unwrap().unwrap();
            b.join().unwrap().unwrap();
        });
        assert_eq!(q.used.load(Ordering::Acquire), 0);
    }
    q.reserve(1_000).unwrap();
}

#[tokio::test]
async fn body_hashes_and_put_buffer_preserve_contracts() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(Quota::open(dir.path(), 1_000_000).unwrap());
    let queue = crate::server::md5_batch::Queue::default();
    let payload = b"gamja-s3-spool-checksum-contract";
    let wire = [0x42u8; 32];

    let mut h1 = BodyHashes::new(&http::HeaderMap::new(), Some(wire), None);
    assert!(h1.additional.is_none());
    h1.update(payload, &queue, async { Ok(()) }).await.unwrap();
    let mut s1 = Spool::empty(quota.clone());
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
    hdrs.insert("x-amz-trailer", "x-amz-checksum-crc32c".parse().unwrap());
    hdrs.insert("x-amz-checksum-algorithm", "CRC64NVME".parse().unwrap());
    let mut h2 = BodyHashes::new(&hdrs, None, None);
    assert!(h2.additional.is_some());
    for part in [&payload[..10], &payload[10..]] {
        h2.update(part, &queue, async { Ok(()) }).await.unwrap();
    }
    let mut s2 = Spool::empty(quota);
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
