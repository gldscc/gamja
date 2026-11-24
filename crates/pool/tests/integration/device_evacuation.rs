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
        let members = ["a", "b", "c"].map(|name| directory.join(name));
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
    let a = directory.path().join("a");
    let b = directory.path().join("b");
    let c = directory.path().join("c");
    let pool = pool::Pool::create_image(&a, 2 << 20, Limits::default()).unwrap();
    pool.raw_store().join_online_image(&b, 512 << 20).unwrap();
    // Fill control's active capacity so the body has extents on member1.
    let mut source = vec![0; 4 << 20];
    let mut random = 0x123456789abcdefu64;
    for b in &mut source {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        *b = random as u8;
    }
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
    pool.raw_store().join_online_image(&c, 512 << 20).unwrap();
    let before = pool.blob().stats().unwrap();
    drop(pool);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "device_evacuation::interrupted_member_evacuation_reopens_original_members_and_can_safely_retry",
        ])
        .env(RECOVERY_CHILD, directory.path())
        .spawn()
        .unwrap();
    let copied = directory.path().join("copied");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !copied.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let killed_during_copy = copied.exists() && child.kill().is_ok();
    if !killed_during_copy {
        let _ = child.kill();
    }
    assert!(!child.wait().unwrap().success());
    assert!(killed_during_copy);
    let pool = pool::Pool::open(&[a.clone(), b.clone(), c.clone()], Limits::default()).unwrap();
    let mut bytes = Vec::new();
    pool.objects()
        .get_range(&object, 0, source.len() as u64, &mut bytes)
        .unwrap();
    assert_eq!(bytes, source);
    pool.drain(Duration::from_secs(3)).unwrap();
    let result = pool::evacuation::remove(&pool, 1, |_, _| Ok(())).unwrap();
    assert!(result.copied_chunks > 0);
    drop(pool);
    assert!(volume::device::Group::open(&[b]).is_err());
    let reopened = pool::Pool::open(&[a, c], Limits::default()).unwrap();
    let after = reopened.blob().stats().unwrap();
    assert_eq!(before.unique_chunks, after.unique_chunks);
    assert_eq!(before.stored_chunk_bytes, after.stored_chunk_bytes);
    let mut bytes = Vec::new();
    reopened
        .objects()
        .get_range(&object, 0, source.len() as u64, &mut bytes)
        .unwrap();
    assert_eq!(bytes, source);
}
