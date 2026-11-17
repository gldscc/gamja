use volume::{Limits, Store, device::Group};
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
    store.grow_online_image(0, 256 << 20).unwrap();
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
