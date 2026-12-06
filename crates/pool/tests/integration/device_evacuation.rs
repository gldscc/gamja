#![allow(clippy::disallowed_methods)]
use crate::support::{pattern_bytes, read_object};
use contracts::ObjectService;
use model::{DatasetId, ObjectCondition};
use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
use volume::Limits;

const RECOVERY_CHILD: &str = "GAMJA_TEST_EVACUATION_DIRECTORY";

#[test]
fn interrupted_member_evacuation_reopens_original_members_and_can_safely_retry() {
    if let Some(path) = std::env::var_os(RECOVERY_CHILD) {
        let directory = PathBuf::from(path);
        let members = ["a", "b", "c"].map(|n| directory.join(n));
        let pool = pool::Pool::open(&members, Limits::default()).unwrap();
        pool.drain(Duration::from_secs(3)).unwrap();
        pool::evacuation::remove(&pool, 1, |copied, _| {
            if copied > 0 {
                std::fs::write(directory.join("copied"), [])?;
                loop {
                    std::thread::park();
                }
            }
            Ok(())
        })
        .unwrap();
        panic!("evacuation did not move any payload");
    }
    let directory = tempfile::tempdir().unwrap();
    let [a, b, c] = ["a", "b", "c"].map(|n| directory.path().join(n));
    let pool = pool::Pool::create_image(&a, 2 << 20, Limits::default()).unwrap();
    pool.raw_store().join_online_image(&b, 512 << 20).unwrap();
    let source = pattern_bytes(4 << 20, 0x123456789abcdef);
    let object = pool
        .objects()
        .put_object(
            DatasetId(1),
            "body",
            &mut std::io::Cursor::new(&source),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    // Seed physical volume ExtentRef segments on member 1 so device evacuation relocates segments.
    let ext_key_prefix = volume::extent::EXTENT_REF_PREFIX;
    let mut ext_addrs = Vec::new();
    for (idx, chunk) in source.chunks(512 * 1024).enumerate() {
        let mut k = ext_key_prefix.to_vec();
        k.extend_from_slice(format!("evac/{idx:02}").as_bytes());
        let addr = pool
            .raw_store()
            .transaction(|tx| {
                let addr = tx.append_bytes(chunk)?;
                let ext = volume::extent::ExtentRef {
                    address: addr,
                    byte_len: chunk.len() as u32,
                    flags: 1,
                };
                tx.put(&k, &ext.encode())?;
                Ok(addr)
            })
            .unwrap();
        ext_addrs.push((k, addr, chunk.len()));
    }
    pool.raw_store().join_online_image(&c, 512 << 20).unwrap();
    let before = pool.blob().stats().unwrap();
    drop(pool);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "device_evacuation::interrupted_member_evacuation_reopens_original_members_and_can_safely_retry"])
        .env(RECOVERY_CHILD, directory.path())
        .spawn().unwrap();
    let copied = directory.path().join("copied");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !copied.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let killed_during_copy = copied.exists() && child.kill().is_ok();
    if !killed_during_copy {
        let _ = child.kill();
    }
    assert!(!child.wait().unwrap().success() && killed_during_copy);

    let pool = pool::Pool::open(&[a.clone(), b.clone(), c.clone()], Limits::default()).unwrap();
    assert_eq!(read_object(pool.objects().as_ref(), &object), source);
    pool.drain(Duration::from_secs(3)).unwrap();
    assert!(
        pool::evacuation::remove(&pool, 1, |_, _| Ok(()))
            .unwrap()
            .copied_chunks
            > 0
    );
    drop(pool);
    assert!(volume::device::Group::open(&[b]).is_err());

    let reopened = pool::Pool::open(&[a, c], Limits::default()).unwrap();
    let after = reopened.blob().stats().unwrap();
    assert_eq!(
        (before.unique_chunks, before.stored_chunk_bytes),
        (after.unique_chunks, after.stored_chunk_bytes)
    );
    assert_eq!(read_object(reopened.objects().as_ref(), &object), source);
}

#[test]
fn evacuation_throttle_enforces_mbps_and_runs_uncapped_when_zero() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = ["a", "b", "c"].map(|n| dir.path().join(n));
    let pool = pool::Pool::create_image(&a, 2 << 20, Limits::default()).unwrap();
    pool.raw_store().join_online_image(&b, 512 << 20).unwrap();
    // Write ~3.6 MiB of incompressible bytes (member 0 holds ~2 MiB, so >1.5 MiB lands on member 1)
    // forcing a 1 MB/s throttle to pace past its initial 1_000_000-byte burst.
    let mut source = vec![0u8; 3_600 * 1024];
    for (idx, chunk) in source.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = model::splitmix64((idx as u64).wrapping_add(0x99aa_bbcc_ddee_ff01)).to_le_bytes();
    }
    let object = pool
        .objects()
        .put_object(
            DatasetId(1),
            "throttled-body",
            &mut std::io::Cursor::new(&source),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    for (idx, chunk) in source.chunks(512 * 1024).enumerate() {
        let mut k = volume::extent::EXTENT_REF_PREFIX.to_vec();
        k.extend_from_slice(format!("throttle/{idx:02}").as_bytes());
        pool.raw_store()
            .transaction(|tx| {
                let addr = tx.append_bytes(chunk)?;
                let ext = volume::extent::ExtentRef {
                    address: addr,
                    byte_len: chunk.len() as u32,
                    flags: 1,
                };
                tx.put(&k, &ext.encode())
            })
            .unwrap();
    }
    pool.raw_store().join_online_image(&c, 512 << 20).unwrap();
    pool.drain(Duration::from_secs(3)).unwrap();

    // Limit = 1 MB/s -> moving >1.5 MB must take >300ms via AtomicTokenBucket pacing.
    let limit = Arc::new(AtomicU32::new(1));
    let started = Instant::now();
    let stats =
        pool::evacuation::remove_with_limit_mbps(&pool, 1, Arc::clone(&limit), |_, _| Ok(()))
            .unwrap();
    let throttled_elapsed = started.elapsed();
    assert!(stats.copied_bytes > 1_000_000);
    assert!(
        throttled_elapsed >= Duration::from_millis(250),
        "expected throttled evacuation >= 250ms, got {throttled_elapsed:?}"
    );
    drop(pool);

    // Reopen without member 1, join member d, and verify limit=0 runs uncapped.
    let d = dir.path().join("d");
    let reopened = pool::Pool::open(&[a.clone(), c.clone()], Limits::default()).unwrap();
    assert_eq!(read_object(reopened.objects().as_ref(), &object), source);
    reopened
        .raw_store()
        .join_online_image(&d, 512 << 20)
        .unwrap();
    reopened.drain(Duration::from_secs(3)).unwrap();
    limit.store(0, Ordering::Release);
    let stats_uncapped =
        pool::evacuation::remove_with_limit_mbps(&reopened, 2, limit, |_, _| Ok(())).unwrap();
    assert!(stats_uncapped.copied_bytes > 1_000_000);
    drop(reopened);

    let final_pool = pool::Pool::open(&[a, d], Limits::default()).unwrap();
    assert_eq!(read_object(final_pool.objects().as_ref(), &object), source);
}
