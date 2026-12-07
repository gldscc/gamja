use crate::support::create_store;
use std::os::unix::fs::FileExt;
use volume::{
    Error, Limits, PAGE_BYTES, SEGMENT_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
};

#[test]
fn online_expansion_spreads_segments_preserves_views_rejects_bad_media_and_fences_on_fault()
-> volume::Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let (first, second) = (dir.path().join("first"), dir.path().join("second"));
        let mut group = Group::create_image(&first, 1024 << 20)?;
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
    {
        let dir = tempfile::tempdir()?;
        let (first, second, nonblank, capacity) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("nonblank"),
            16 << 20,
        );
        let file = std::fs::File::create_new(&nonblank)?;
        file.set_len(capacity)?;
        file.write_all_at(b"keep media", capacity - 10)?;
        file.sync_all()?;
        drop(file);

        let store = create_store(&first, capacity, Limits::default());
        store.transaction(|tx| tx.put(b"key", b"old"))?;
        let generation = store.generation()?;
        assert!(
            matches!(
                store.join_online_image(&nonblank, capacity),
                Err(Error::Conflict(_))
            ) && store.generation()? == generation
        );
        let mut data = [0; 10];
        std::fs::File::open(nonblank)?.read_exact_at(&mut data, capacity - 10)?;
        assert_eq!(&data, b"keep media");

        let (old, root) = (store.snapshot()?, store.root()?);
        assert_eq!(
            (store.join_online_image(&second, capacity)?, store.root()?),
            (1, root)
        );
        let btree_cap0 = store.block_container().btree_window().1;
        let expanded = store.grow_online_image(1, 32 << 20)?;
        assert_eq!(store.snapshot()?.generation(), expanded);
        store.transaction(|tx| tx.put(b"key", b"new"))?;
        assert!(
            old.generation() == generation
                && old.get(b"key")?.unwrap().as_slice() == b"old"
                && store.get(b"key")?.unwrap().as_slice() == b"new"
                && !store.is_draining()
        );
        let metrics = store.telemetry();
        assert!(metrics.reads >= 2 && metrics.writes >= 2 && metrics.write_bytes > 0);
        let snapshot = store.snapshot()?;
        let space = snapshot.space_stats()?;
        assert_eq!(
            space.allocated_extent_bytes
                + space.reusable_extent_bytes
                + space.unallocated_extent_bytes
                + space.reserved_bytes,
            btree_cap0 + (32 << 20)
        );
        drop((snapshot, old));
        store.drain(std::time::Duration::from_secs(1))?;
        assert!(store.grow_online_image(1, 64 << 20).is_err() && store.is_draining());
        drop(store);
        assert_eq!(
            Store::new(Group::open(&[first, second])?, Limits::default())?
                .get(b"key")?
                .unwrap()
                .as_slice(),
            b"new"
        );
    }
    let dir = tempfile::tempdir()?;
    let store = create_store(&dir.path().join("a"), 16 << 20, Limits::default());
    store.transaction(|tx| tx.put(b"stable", b"value"))?;
    let old = store.snapshot()?;
    let mut tx = store.begin_write()?;
    tx.inject_fault(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))?;
    tx.abort()?;
    assert!(
        store
            .join_online_image(dir.path().join("b"), 16 << 20)
            .is_err()
            && store.is_fenced()
            && store.begin_write().is_err()
    );
    assert_eq!(old.get(b"stable")?.unwrap().as_slice(), b"value");
    Ok(())
}
