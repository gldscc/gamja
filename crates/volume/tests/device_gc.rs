use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    device::{FaultAction, FaultInjection, Group},
    format,
    page::PageRead,
};
fn image() -> (tempfile::TempDir, std::path::PathBuf, Group) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gc.img");
    let group = Group::create_image(&path, format::DATA_START + 4 * SEGMENT_BYTES).unwrap();
    (dir, path, group)
}
#[test]
fn dead_segments_are_reused_with_new_identity_and_live_bytes_survive() {
    let (_dir, path, mut group) = image();
    // A whole packed extent is now unreachable; the new tree page is independently live.
    let old = group
        .append_bytes(&vec![7; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
        .unwrap();
    group.commit(None).unwrap();
    let live = group.append_page(&[3; PAGE_BYTES]).unwrap();
    group.commit(Some(live)).unwrap();
    // This is not a Tree page, so supply all references explicitly by using no app root.
    group.commit(None).unwrap();
    let stats = group
        .collect_segments(|_, mark| mark(live, PAGE_BYTES))
        .unwrap();
    assert!(stats.free_segments >= 1);
    let new = group.append_bytes(&[8; 100]).unwrap();
    assert_eq!(new.segment, old.segment);
    assert!(new.generation > old.generation);
    group.commit(None).unwrap();
    assert_eq!(group.read_page(live).unwrap(), [3; PAGE_BYTES]);
    assert!(group.read_at(old, &mut [0; 1]).is_err());
    drop(group);
    let mut group = Group::open(&[path]).unwrap();
    assert_eq!(group.read_page(live).unwrap(), [3; PAGE_BYTES]);
    let mut bytes = [0; 100];
    group.read_at(new, &mut bytes).unwrap();
    assert_eq!(bytes, [8; 100]);
    group
        .collect_segments(|_, mark| {
            mark(live, PAGE_BYTES)?;
            mark(new, 100)
        })
        .unwrap();
}
#[test]
fn direct_reader_pin_prevents_any_reuse_even_after_root_checkpoints() {
    let (_d, _p, mut g) = image();
    let p = g.append_page(&[1; PAGE_BYTES]).unwrap();
    g.commit(None).unwrap();
    let view = g.snapshot_reader().unwrap();
    assert!(g.collect_segments(|_, _| Ok(())).is_err());
    assert_eq!(view.read_page(p).unwrap(), [1; PAGE_BYTES]);
    drop(view);
    assert!(g.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
}
#[test]
fn every_collection_write_flush_and_inventory_publication_fault_preserves_live_payload() {
    let (_d, _p, mut dry) = image();
    let address = dry.append_bytes(b"acknowledged").unwrap();
    dry.commit(None).unwrap();
    dry.inject_fault(None).unwrap();
    dry.collect_segments(|_, m| m(address, 12)).unwrap();
    let events = dry.io_events();
    drop(dry);
    for event in 1..=events {
        let (_dir, path, mut group) = image();
        let address = group.append_bytes(b"acknowledged").unwrap();
        group.commit(None).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event,
                action: if event % 2 == 0 {
                    FaultAction::Tear { bytes: 211 }
                } else {
                    FaultAction::FailAfter
                },
            }))
            .unwrap();
        assert!(group.collect_segments(|_, m| m(address, 12)).is_err());
        drop(group);
        let mut group = Group::open(&[path]).unwrap();
        let mut b = [0; 12];
        group.read_at(address, &mut b).unwrap();
        assert_eq!(&b, b"acknowledged");
        group.collect_segments(|_, m| m(address, 12)).unwrap();
    }
}
#[test]
fn store_collection_requires_drain_and_marks_tree_overflow_pages() {
    use std::{sync::Arc, time::Duration};
    let (_d, path, group) = image();
    let store = Arc::new(volume::Store::new(group, Default::default()).unwrap());
    let mut tx = store.begin_write().unwrap();
    tx.put(b"large", &vec![9; 20000]).unwrap();
    tx.commit().unwrap();
    assert!(store.collect_segments(|_, _| Ok(())).is_err());
    let pinned = store.snapshot().unwrap();
    assert!(store.drain(Duration::ZERO).is_err());
    assert!(store.collect_segments(|_, _| Ok(())).is_err());
    drop(pinned);
    // Admission stays closed after a timed-out drain. The collector releases the
    // published anchor once the last admitted reader has gone.
    store
        .collect_segments(|source, _| {
            assert_eq!(&source.get(b"large")?.unwrap()[..], &vec![9; 20000]);
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = volume::Store::new(Group::open(&[path]).unwrap(), Default::default()).unwrap();
    assert_eq!(&store.get(b"large").unwrap().unwrap()[..], &vec![9; 20000]);
}

#[test]
fn reuse_commit_failure_never_clobbers_acknowledged_live_extents() {
    for event in 1..=5 {
        let (_dir, path, mut group) = image();
        let dead = group
            .append_bytes(&vec![4; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
            .unwrap();
        group.commit(None).unwrap();
        let live = group.append_page(&[6; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        group.collect_segments(|_, m| m(live, PAGE_BYTES)).unwrap();
        let payload = group.append_bytes(b"new payload").unwrap();
        assert_eq!(payload.segment, dead.segment);
        let root = group.append_page(&[8; PAGE_BYTES]).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
        assert!(group.commit(Some(root)).is_err());
        drop(group);
        let mut group = Group::open(&[path]).unwrap();
        assert_eq!(group.read_page(live).unwrap(), [6; PAGE_BYTES]);
        if group.root() == Some(root) {
            let mut b = [0; 11];
            group.read_at(payload, &mut b).unwrap();
            assert_eq!(&b, b"new payload");
        } else {
            let retry = group.append_bytes(b"retry bytes").unwrap();
            assert_eq!(retry.segment, dead.segment);
            group.commit(None).unwrap();
            assert_eq!(group.read_page(live).unwrap(), [6; PAGE_BYTES]);
        }
    }
}
#[test]
fn allocator_bank_corruption_and_old_format_are_rejected_without_formatting() {
    use std::{
        fs::OpenOptions,
        io::{Read, Seek, SeekFrom, Write},
    };
    let (_dir, path, group) = image();
    drop(group);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(format::BANK_START + 91)).unwrap();
    file.write_all(&[9]).unwrap();
    file.sync_all().unwrap();
    assert!(Group::open(std::slice::from_ref(&path)).is_err());
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut before = [0; PAGE_BYTES];
    file.read_exact(&mut before).unwrap();
    before[..8].copy_from_slice(b"GAMJAV00");
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&before).unwrap();
    file.sync_all().unwrap();
    assert!(Group::open(std::slice::from_ref(&path)).is_err());
    let mut after = [0; PAGE_BYTES];
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut after).unwrap();
    assert_eq!(before, after);
}

#[test]
fn geometry_maintenance_cannot_acknowledge_or_disguise_reused_payload_below_highwater() {
    use std::time::Duration;
    let (_dir, _path, mut group) = image();
    let old = group
        .append_bytes(&vec![1; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
        .unwrap();
    group.commit(None).unwrap();
    let live = group.append_page(&[5; PAGE_BYTES]).unwrap();
    group.commit(None).unwrap();
    let store = volume::Store::new(group, Default::default()).unwrap();
    store.drain(Duration::from_secs(1)).unwrap();
    store
        .collect_segments(|_, mark| mark(live, PAGE_BYTES))
        .unwrap();
    let result = store.drained_maintenance(|group| {
        let address = group.append_bytes(b"discard me")?;
        assert_eq!(address.segment, old.segment);
        Ok(address)
    });
    assert!(matches!(result, Err(volume::Error::Conflict(_))));
    assert!(!store.is_fenced());
    let result = store.drained_maintenance(|group| {
        group.append_bytes(b"ack orphan")?;
        group.commit(None)
    });
    assert!(matches!(result, Err(volume::Error::OutcomeUnknown(_))));
    assert!(store.is_fenced());
}

#[test]
fn shared_inventory_cache_tracks_bank_publication_and_reopen_instead_of_reviving_free_addresses() {
    let (_dir, path, mut group) = image();
    let dead = group
        .append_bytes(&vec![2; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
        .unwrap();
    group.commit(None).unwrap();
    let live = group.append_bytes(b"live").unwrap();
    group.commit(None).unwrap();
    let mut bytes = [0; 4];
    group.read_at(live, &mut bytes).unwrap();
    for _ in 0..6 {
        group.collect_segments(|_, mark| mark(live, 4)).unwrap();
        assert!(group.read_at(dead, &mut [0; 1]).is_err());
        group.read_at(live, &mut bytes).unwrap();
        assert_eq!(&bytes, b"live");
        drop(group);
        group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert!(group.read_at(dead, &mut [0; 1]).is_err());
        group.read_at(live, &mut bytes).unwrap();
        assert_eq!(&bytes, b"live");
    }
}
