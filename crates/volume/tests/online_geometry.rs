use volume::{Limits, Store, device::Group};
#[test]
fn new_payload_segments_spread_to_added_members_and_survive_reopen() -> volume::Result<()> {
    let directory = tempfile::tempdir()?;
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let limits = Limits::default();
    let mut group = Group::create_image(&first, 256 << 20)?;
    let original = group.append_bytes(b"before growth")?;
    let block = vec![0u8; 1024 * 1024];
    let mut remaining =
        volume::SEGMENT_BYTES as usize - volume::PAGE_BYTES - b"before growth".len();
    while remaining > 0 {
        let size = remaining.min(block.len());
        assert_eq!(group.append_bytes(&block[..size])?.device, 0);
        remaining -= size;
    }
    group.commit(None)?;
    assert_eq!(group.join_image(&second, 256 << 20)?, 1);
    let added = group.append_bytes(b"after growth")?;
    assert_eq!((original.device, added.device), (0, 1));
    group.commit(None)?;
    drop(group);
    let reopened = Store::new(Group::open(&[first, second])?, limits)?;
    let snapshot = reopened.snapshot()?;
    let mut old = [0; 13];
    let mut new = [0; 12];
    snapshot.read_bytes(original, &mut old)?;
    snapshot.read_bytes(added, &mut new)?;
    assert_eq!(&old, b"before growth");
    assert_eq!(&new, b"after growth");
    Ok(())
}

#[test]
fn online_join_rejects_payload_outside_a_zeroed_control_area() -> volume::Result<()> {
    use std::os::unix::fs::FileExt;
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("source");
    let target = directory.path().join("target");
    let capacity = 16 << 20;
    let file = std::fs::File::create_new(&target)?;
    file.set_len(capacity)?;
    file.write_all_at(b"keep media", capacity - 10)?;
    file.sync_all()?;
    drop(file);
    let store = Store::new(Group::create_image(source, capacity)?, Limits::default())?;
    let generation = store.generation()?;
    assert!(matches!(
        store.join_online_image(&target, capacity),
        Err(volume::Error::Conflict(_))
    ));
    assert_eq!(store.generation()?, generation);
    let mut data = [0; 10];
    std::fs::File::open(target)?.read_exact_at(&mut data, capacity - 10)?;
    assert_eq!(&data, b"keep media");
    Ok(())
}

#[test]
fn online_expansion_preserves_old_views_and_reopens_acknowledged_members() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a");
    let second = dir.path().join("b");
    let store = Store::new(
        Group::create_image(&first, 128 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
    let old = store.snapshot().unwrap();
    let generation = old.generation();
    let root = old.root();
    assert_eq!(store.join_online_image(&second, 128 << 20).unwrap(), 1);
    assert_eq!(store.root().unwrap(), root);
    let expanded = store.grow_online_image(0, 256 << 20).unwrap();
    assert_eq!(store.snapshot().unwrap().generation(), expanded);
    store.transaction(|tx| tx.put(b"key", b"new")).unwrap();
    assert_eq!(old.generation(), generation);
    assert_eq!(old.get(b"key").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(store.get(b"key").unwrap().unwrap().as_slice(), b"new");
    assert!(!store.is_draining());
    let metrics = store.telemetry();
    assert!(metrics.reads >= 2);
    assert!(metrics.writes >= 2);
    assert!(metrics.write_bytes > 0);
    let snapshot = store.snapshot().unwrap();
    let space = snapshot.space_stats().unwrap();
    assert_eq!(
        space.allocated_extent_bytes
            + space.reusable_extent_bytes
            + space.unallocated_extent_bytes
            + space.reserved_bytes,
        384 << 20
    );
    drop(snapshot);
    drop(old);
    drop(store);
    let reopened = Store::new(Group::open(&[first, second]).unwrap(), Limits::default()).unwrap();
    assert_eq!(reopened.get(b"key").unwrap().unwrap().as_slice(), b"new");
}
#[test]
fn expansion_never_resumes_a_drained_owner() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a");
    let store = Store::new(
        Group::create_image(first, 128 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store.drain(std::time::Duration::from_secs(1)).unwrap();
    assert!(store.grow_online_image(0, 256 << 20).is_err());
    assert!(store.is_draining());
}

#[test]
fn ambiguous_online_membership_failure_fences_new_admission() {
    use volume::device::{FaultAction, FaultInjection};
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a");
    let second = dir.path().join("b");
    let store = Store::new(
        Group::create_image(&first, 128 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store.transaction(|tx| tx.put(b"stable", b"value")).unwrap();
    let old = store.snapshot().unwrap();
    let mut tx = store.begin_write().unwrap();
    tx.inject_fault(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))
    .unwrap();
    tx.abort().unwrap();
    assert!(store.join_online_image(second, 128 << 20).is_err());
    assert!(store.is_fenced());
    assert!(store.begin_write().is_err());
    assert_eq!(old.get(b"stable").unwrap().unwrap().as_slice(), b"value");
}
