use std::{
    fs::OpenOptions,
    io::{Seek, SeekFrom, Write},
    sync::Arc,
    time::Duration,
};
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
fn dead_segments_are_reused_with_new_identity_and_inventory_tracks_reopen() {
    let (_dir, path, mut group) = image();
    let old = group
        .append_bytes(&vec![7; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
        .unwrap();
    group.commit(None).unwrap();
    let live = group.append_page(&[3; PAGE_BYTES]).unwrap();
    group.commit(Some(live)).unwrap();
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

    // Repeated collection + reopen never revives retired addresses.
    for _ in 0..2 {
        drop(group);
        group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert!(group.read_at(old, &mut [0; 1]).is_err());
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
}

#[test]
fn reader_pin_and_store_drain_gate_reuse_and_preserve_tree_overflow_and_maintenance() {
    // 1. Direct reader pin blocks segment collection until dropped.
    {
        let (_d, _p, mut g) = image();
        let p = g.append_page(&[1; PAGE_BYTES]).unwrap();
        g.commit(None).unwrap();
        let view = g.snapshot_reader().unwrap();
        assert!(g.collect_segments(|_, _| Ok(())).is_err());
        assert_eq!(view.read_page(p).unwrap(), [1; PAGE_BYTES]);
        drop(view);
        assert!(g.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
    }

    // 2. Store collection requires drain and marks tree overflow pages.
    {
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

    // 3. Drained maintenance refuses uncommitted reuse and fences on unauthorized commits.
    let (_d, _path, mut group) = image();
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
fn collection_and_reuse_commit_faults_preserve_live_payload_and_reject_bank_corruption() {
    // 1. Every collection I/O boundary fault preserves acknowledged live payload.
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

    // 2. Reuse commit failures never clobber acknowledged live extents.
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

    // 3. Allocator bank corruption fails closed on open.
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
    assert!(Group::open(&[path]).is_err());
}

#[test]
fn epoch_deferred_pending_free_and_snapshot_pin_starvation_guard() {
    use std::time::Instant;
    use volume::{Error, Limits, SegmentRef, SnapshotPinPolicy, Store};

    // 1. Epoch-deferred pending_free holds segments while Snapshot(G <= G_retire) is pinned,
    //    reclaims immediately once older reader drops (even while newer Snapshot(G > G_retire)
    //    is alive), and survives reopen.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("epoch-reclaim.img");
        let group = Group::create_image(&path, format::DATA_START + 6 * SEGMENT_BYTES).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();

        let mut old_addr = None;
        store
            .transaction(|tx| {
                let addr = tx.append_bytes(b"old-payload-in-seg0")?;
                old_addr = Some(addr);
                tx.put(b"live", b"v1")
            })
            .unwrap();
        let old_addr = old_addr.unwrap();
        let old_seg = SegmentRef::from_address(old_addr);

        // Pin reader at G_old before sealing & retiring old_seg.
        let old_snap = store.snapshot().unwrap();
        let g_old = old_snap.generation();
        assert_eq!(store.min_active_reader_gen(), Some(g_old));

        // Seal data segment so old_seg is closed, then advance generation with a live write.
        store.seal_active_data_segments().unwrap();
        let mut live_addr = None;
        store
            .transaction(|tx| {
                let addr = tx.append_bytes(b"surviving-payload")?;
                live_addr = Some(addr);
                tx.put(b"live", b"v2")
            })
            .unwrap();
        let live_addr = live_addr.unwrap();
        assert_ne!(live_addr.segment, old_addr.segment);

        let g_retire = store.generation().unwrap();
        assert!(g_retire > g_old);
        assert_eq!(
            store.retire_closed_segments(&[old_seg], g_retire).unwrap(),
            1
        );
        // Deduplicated re-enqueue keeps earliest retired_at and does not double-count.
        assert_eq!(
            store
                .retire_closed_segments(&[old_seg], g_retire + 5)
                .unwrap(),
            0
        );
        assert_eq!(store.queued_pending_free_segments(), 1);
        assert_eq!(store.pending_free_segments(), 1);

        // Blocked while old_snap (g_old <= g_retire) is pinned!
        let blocked = store.reclaim_eligible_segments().unwrap();
        assert_eq!(blocked.reclaimed_segments, 0);
        assert_eq!(store.queued_pending_free_segments(), 1);
        // old_snap can still read old_addr intact!
        let mut buf = [0u8; 19];
        old_snap.read_bytes(old_addr, &mut buf).unwrap();
        assert_eq!(&buf, b"old-payload-in-seg0");

        // Advance one generation and pin a newer snapshot (g_new > g_retire).
        store.transaction(|tx| tx.put(b"k2", b"val2")).unwrap();
        let new_snap = store.snapshot().unwrap();
        assert!(new_snap.generation() > g_retire);

        // Still blocked until old_snap drops.
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            0
        );
        drop(old_snap);
        assert_eq!(store.min_active_reader_gen(), Some(new_snap.generation()));

        // Now min_active_reader_gen > g_retire -> reclaims immediately even with new_snap open!
        let stats = store.reclaim_eligible_segments().unwrap();
        assert_eq!(stats.reclaimed_segments, 1);
        assert_eq!(stats.reclaimed_bytes, SEGMENT_BYTES);
        assert!(stats.generation > g_retire);
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 1);
        assert_eq!(store.pending_free_segments(), 1);

        // new_snap remains completely readable after online bank swap.
        assert_eq!(new_snap.get(b"live").unwrap().unwrap().as_ref(), b"v2");
        let mut live_buf = [0u8; 17];
        new_snap.read_bytes(live_addr, &mut live_buf).unwrap();
        assert_eq!(&live_buf, b"surviving-payload");
        drop(new_snap);

        // Seal current data cursor and confirm allocator reuses old_seg with higher generation!
        store.seal_active_data_segments().unwrap();
        let mut reused = None;
        store
            .transaction(|tx| {
                reused = Some(tx.append_bytes(b"reused-after-epoch-gc")?);
                Ok(())
            })
            .unwrap();
        let reused = reused.unwrap();
        assert_eq!(reused.segment, old_seg.segment);
        assert!(reused.generation > old_seg.generation);

        // Reopen and verify full durability and bank verification.
        drop(store);
        let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
        assert_eq!(reopened.get(b"live").unwrap().unwrap().as_ref(), b"v2");
        let mut check = [0u8; 21];
        reopened.read_bytes(reused, &mut check).unwrap();
        assert_eq!(&check, b"reused-after-epoch-gc");
        let mut live_check = [0u8; 17];
        reopened.read_bytes(live_addr, &mut live_check).unwrap();
        assert_eq!(&live_check, b"surviving-payload");
    }

    // 2. Snapshot Pin Starvation Guard: zombie reader exceeding high-pressure TTL (>= 90%) is
    //    revoked cleanly, fails closed on every subsequent read without ever reading freed/reused
    //    extents, and unblocks GC reclamation immediately.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin-starvation.img");
        let group = Group::create_image(&path, format::DATA_START + 6 * SEGMENT_BYTES).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        store
            .set_snapshot_pin_policy(SnapshotPinPolicy {
                snapshot_pin_ttl: Duration::from_secs(1800),
                high_pressure_pin_ttl: Duration::from_secs(300),
                high_pressure_disk_usage_pct: 90,
            })
            .unwrap();

        let mut victim_addr = None;
        store
            .transaction(|tx| {
                victim_addr = Some(tx.append_bytes(b"victim-segment-bytes")?);
                tx.put(b"doc", b"v1")
            })
            .unwrap();
        let victim_addr = victim_addr.unwrap();
        let victim_seg = SegmentRef::from_address(victim_addr);

        // Open a zombie snapshot pinning victim_seg.
        let zombie = store.snapshot().unwrap();
        store.seal_active_data_segments().unwrap();
        store.transaction(|tx| tx.put(b"doc", b"v2")).unwrap();
        let g_retire = store.generation().unwrap();
        store
            .retire_closed_segments(&[victim_seg], g_retire)
            .unwrap();
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            0
        );

        // At +400s: NOT expired under 80% disk usage (TTL=1800s), YES expired under 90% (TTL=300s)!
        let future = Instant::now() + Duration::from_secs(400);
        assert_eq!(store.snapshot_pin_pressure_expired(future, 80), 0);
        assert_eq!(store.snapshot_pin_pressure_expired(future, 90), 1);
        assert_eq!(store.expire_stale_snapshot_pins_at(future, 80), 0);
        assert!(!zombie.is_pin_revoked());

        // Trigger high-pressure pin expiration (>= 90%): revokes zombie pin and advances epoch!
        assert_eq!(store.expire_stale_snapshot_pins_at(future, 90), 1);
        assert!(zombie.is_pin_revoked());
        assert_eq!(store.min_active_reader_gen(), None);
        assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);

        // Segment now reclaims immediately even though caller still holds `zombie`!
        let stats = store.reclaim_eligible_segments().unwrap();
        assert_eq!(stats.reclaimed_segments, 1);

        // Overwrite the reclaimed segment with fresh data!
        let mut overwritten = None;
        store
            .transaction(|tx| {
                overwritten = Some(tx.append_bytes(b"FRESH-OVERWRITTEN!!!")?);
                Ok(())
            })
            .unwrap();
        assert_eq!(overwritten.unwrap().segment, victim_seg.segment);

        // Every read/clone/export path on `zombie` MUST fail closed with Error::Conflict and NEVER
        // observe overwritten bytes or corruption.
        let mut out = [0u8; 20];
        assert!(matches!(
            zombie.read_bytes(victim_addr, &mut out),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(zombie.get(b"doc"), Err(Error::Conflict(_))));
        assert!(matches!(zombie.scan(None, 8), Err(Error::Conflict(_))));
        assert!(matches!(zombie.try_clone(), Err(Error::Conflict(_))));
        assert!(matches!(zombie.space_stats(), Err(Error::Conflict(_))));
        assert!(matches!(zombie.export(None), Err(Error::Conflict(_))));
    }

    // 3. Concurrent readers racing with pin revocation + segment reclaim + reuse experience
    //    ZERO use-after-reclaim corruption (only Ok(original_bytes) or clean Err(Conflict)).
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("concurrent-pin-revoke.img");
        let group = Group::create_image(&path, format::DATA_START + 6 * SEGMENT_BYTES).unwrap();
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());

        let original = vec![0x5Au8; 8192];
        let mut addr = None;
        store
            .transaction(|tx| {
                addr = Some(tx.append_bytes(&original)?);
                tx.put(b"k", b"v1")
            })
            .unwrap();
        let addr = addr.unwrap();
        let seg = SegmentRef::from_address(addr);

        let reader_snap = store.snapshot().unwrap();
        store.seal_active_data_segments().unwrap();
        store.transaction(|tx| tx.put(b"k", b"v2")).unwrap();
        let g_retire = store.generation().unwrap();
        store.retire_closed_segments(&[seg], g_retire).unwrap();

        let reader_original = original.clone();
        let reader_thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; reader_original.len()];
            let mut ok_reads = 0usize;
            let mut revoked_reads = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match reader_snap.read_bytes(addr, &mut buf) {
                    Ok(()) => {
                        assert_eq!(
                            buf, reader_original,
                            "use-after-reclaim data race detected!"
                        );
                        ok_reads += 1;
                    }
                    Err(Error::Conflict(_)) => {
                        revoked_reads += 1;
                        break;
                    }
                    Err(other) => {
                        panic!("unexpected error during concurrent pin revocation: {other}")
                    }
                }
            }
            (ok_reads, revoked_reads)
        });

        std::thread::sleep(Duration::from_millis(10));
        let expired =
            store.expire_stale_snapshot_pins_at(Instant::now() + Duration::from_secs(400), 95);
        assert_eq!(expired, 1);
        let stats = store.reclaim_eligible_segments().unwrap();
        assert_eq!(stats.reclaimed_segments, 1);
        let overwrite = vec![0xA5u8; 8192];
        let mut new_addr = None;
        store
            .transaction(|tx| {
                new_addr = Some(tx.append_bytes(&overwrite)?);
                Ok(())
            })
            .unwrap();
        assert_eq!(new_addr.unwrap().segment, seg.segment);

        let (_ok_reads, revoked_reads) = reader_thread.join().unwrap();
        assert!(
            revoked_reads >= 1,
            "reader must fail closed with Conflict after pin expiration"
        );
    }
}
