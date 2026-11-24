use std::os::unix::fs::FileExt;
use volume::{
    Error, Limits, PAGE_BYTES, SEGMENT_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
};

#[test]
fn online_expansion_spreads_segments_preserves_views_rejects_bad_media_and_fences_on_fault()
-> volume::Result<()> {
    // 1. New payload segments spread to joined members and survive reopen.
    {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let mut group = Group::create_image(&first, 128 << 20)?;
        let original = group.append_bytes(b"before growth")?;
        let block = vec![0u8; 1024 * 1024];
        let mut remaining = SEGMENT_BYTES as usize - PAGE_BYTES - b"before growth".len();
        while remaining > 0 {
            let size = remaining.min(block.len());
            assert_eq!(group.append_bytes(&block[..size])?.device, 0);
            remaining -= size;
        }
        group.commit(None)?;
        assert_eq!(group.join_image(&second, 64 << 20)?, 1);
        let added = group.append_bytes(b"after growth")?;
        assert_eq!((original.device, added.device), (0, 1));
        group.commit(None)?;
        drop(group);
        let reopened = Store::new(Group::open(&[first, second])?, Limits::default())?;
        let snapshot = reopened.snapshot()?;
        let (mut old, mut new) = ([0; 13], [0; 12]);
        snapshot.read_bytes(original, &mut old)?;
        snapshot.read_bytes(added, &mut new)?;
        assert_eq!((&old, &new), (b"before growth", b"after growth"));
    }

    // 2. Online join rejects nonblank media, online expansion preserves old views/accounting, and drained owners refuse growth.
    {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("a");
        let second = dir.path().join("b");
        let nonblank = dir.path().join("nonblank");
        let capacity = 16 << 20;
        let file = std::fs::File::create_new(&nonblank)?;
        file.set_len(capacity)?;
        file.write_all_at(b"keep media", capacity - 10)?;
        file.sync_all()?;
        drop(file);

        let store = Store::new(Group::create_image(&first, capacity)?, Limits::default())?;
        store.transaction(|tx| tx.put(b"key", b"old"))?;
        let generation = store.generation()?;
        assert!(matches!(
            store.join_online_image(&nonblank, capacity),
            Err(Error::Conflict(_))
        ));
        assert_eq!(store.generation()?, generation);
        let mut data = [0; 10];
        std::fs::File::open(nonblank)?.read_exact_at(&mut data, capacity - 10)?;
        assert_eq!(&data, b"keep media");

        let old = store.snapshot()?;
        let root = old.root();
        assert_eq!(store.join_online_image(&second, capacity)?, 1);
        assert_eq!(store.root()?, root);
        let expanded = store.grow_online_image(0, 32 << 20)?;
        assert_eq!(store.snapshot()?.generation(), expanded);
        store.transaction(|tx| tx.put(b"key", b"new"))?;
        assert_eq!(old.generation(), generation);
        assert_eq!(old.get(b"key")?.unwrap().as_slice(), b"old");
        assert_eq!(store.get(b"key")?.unwrap().as_slice(), b"new");
        assert!(!store.is_draining());
        let metrics = store.telemetry();
        assert!(metrics.reads >= 2 && metrics.writes >= 2 && metrics.write_bytes > 0);
        let snapshot = store.snapshot()?;
        let space = snapshot.space_stats()?;
        assert_eq!(
            space.allocated_extent_bytes
                + space.reusable_extent_bytes
                + space.unallocated_extent_bytes
                + space.reserved_bytes,
            48 << 20
        );
        drop((snapshot, old));
        store.drain(std::time::Duration::from_secs(1))?;
        assert!(store.grow_online_image(0, 64 << 20).is_err());
        assert!(store.is_draining());
        drop(store);

        let reopened = Store::new(Group::open(&[first, second])?, Limits::default())?;
        assert_eq!(reopened.get(b"key")?.unwrap().as_slice(), b"new");
    }

    // 3. Ambiguous online membership failure fences new admission while preserving old snapshots.
    let dir = tempfile::tempdir()?;
    let first = dir.path().join("a");
    let second = dir.path().join("b");
    let store = Store::new(Group::create_image(&first, 16 << 20)?, Limits::default())?;
    store.transaction(|tx| tx.put(b"stable", b"value"))?;
    let old = store.snapshot()?;
    let mut tx = store.begin_write()?;
    tx.inject_fault(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))?;
    tx.abort()?;
    assert!(store.join_online_image(second, 16 << 20).is_err());
    assert!(store.is_fenced());
    assert!(store.begin_write().is_err());
    assert_eq!(old.get(b"stable")?.unwrap().as_slice(), b"value");
    Ok(())
}
