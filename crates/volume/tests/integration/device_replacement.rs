use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::FileExt,
    path::Path,
    time::Duration,
};
use volume::{
    Error, Limits, PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
    format::{
        self, DeviceHeader, Root,
        transition::{INTENT_OFFSET, Phase, Record, TARGET_OFFSET},
    },
};

fn page(path: &Path, at: u64) -> [u8; 4096] {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    let mut b = [0; 4096];
    file.read_exact(&mut b).unwrap();
    b
}

fn root(path: &Path) -> Root {
    let header = DeviceHeader::decode(&page(path, 0)).unwrap_or_else(|_| {
        let retired = Record::decode(&page(path, INTENT_OFFSET)).unwrap();
        assert_eq!(retired.phase, Phase::RetiredSource);
        retired.header
    });
    Group::inspect_authoritative_root(path, &header).unwrap()
}

#[test]
fn interrupted_data_member_recovery_and_active_target_protection() -> volume::Result<()> {
    // 1. Interrupted data member replacement recovers cleanly via recover_replacement.
    {
        let dir = tempfile::tempdir()?;
        let control = dir.path().join("control");
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        let mut group = Group::create_image(&control, format::minimum_capacity())?;
        group.append_page(&[1; PAGE_BYTES])?;
        group.commit(None)?;
        assert_eq!(group.join_image(&source, 1 << 20)?, 1);
        let store = Store::new(group, Limits::default())?;
        store.transaction(|tx| tx.put(b"key", b"acknowledged on the data member"))?;
        store.drain(Duration::from_secs(1))?;
        assert!(
            store
                .maintenance(|m| {
                    m.group().inject_fault(Some(FaultInjection {
                        event: 12,
                        action: FaultAction::FailBefore,
                    }))?;
                    m.group()
                        .replace_device(1, &target, Some(1 << 20), |_, _| Ok(()))
                })
                .is_err()
        );
        drop(store);
        assert!(DeviceHeader::decode(&page(&source, 0)).is_err());
        assert!(DeviceHeader::decode(&page(&target, 0)).is_err());
        let retired = Record::decode(&page(&source, INTENT_OFFSET))?;
        let pending = Record::decode(&page(&target, TARGET_OFFSET))?;
        assert_eq!(retired.phase, Phase::RetiredSource);
        assert_eq!(pending.phase, Phase::PendingTarget);
        assert!(retired.same_transfer(&pending));
        let authoritative = root(&control);
        assert_eq!(authoritative.app_root.unwrap().device, 1);
        assert!(Group::recover_replacement(
            &source,
            &target,
            &authoritative
        )?);
        let store = Store::new(Group::open(&[control, target])?, Limits::default())?;
        assert_eq!(
            store.get(b"key")?.unwrap().as_slice(),
            b"acknowledged on the data member"
        );
    }

    // 2. Nonblank media and active targets are rejected without overwriting their headers; pending retry succeeds.
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let pending = dir.path().join("pending");
    let other = dir.path().join("active");
    let capacity = 16 << 20;
    let store = Store::new(Group::create_image(&source, capacity)?, Limits::default())?;
    store.transaction(|tx| tx.put(b"key", b"acknowledged in the source"))?;
    store.drain(Duration::from_secs(1))?;
    let nonblank = dir.path().join("nonblank");
    let file = File::create_new(&nonblank)?;
    file.set_len(capacity)?;
    file.write_all_at(b"old data", capacity - 8)?;
    file.sync_all()?;
    drop(file);
    assert!(matches!(
        store.maintenance(|m| {
            m.group()
                .replace_device(0, &nonblank, Some(capacity), |_, _| {
                    panic!("nonblank media cannot reach copy")
                })
        }),
        Err(Error::Conflict(_))
    ));
    let stopped = store.maintenance(|m| {
        m.group()
            .replace_device(0, &pending, Some(capacity), |_, _| {
                Err(Error::Conflict("pause before copying".into()))
            })
    });
    assert!(matches!(stopped, Err(Error::Conflict(msg)) if msg == "pause before copying"));
    let proof = page(&pending, TARGET_OFFSET);
    assert_eq!(Record::decode(&proof)?.phase, Phase::PendingTarget);

    let active = Store::new(Group::create_image(&other, capacity)?, Limits::default())?;
    active.transaction(|tx| tx.put(b"key", b"acknowledged on the active target"))?;
    drop(active);
    let active_header = page(&other, 0);
    let f = OpenOptions::new().write(true).open(&other)?;
    f.write_all_at(&proof, TARGET_OFFSET)?;
    f.sync_all()?;
    drop(f);
    assert!(matches!(
        store.maintenance(|m| {
            m.group().replace_device(0, &other, Some(capacity), |_, _| {
                panic!("an active target cannot reach copy")
            })
        }),
        Err(Error::Conflict(msg)) if msg == "replacement target is an active device"
    ));
    assert_eq!(page(&other, 0), active_header);

    store.maintenance(|m| {
        m.group()
            .replace_device(0, &pending, Some(capacity), |_, _| Ok(()))
    })?;
    drop(store);
    let recovered = Store::new(Group::open(&[pending])?, Limits::default())?;
    assert_eq!(
        recovered.get(b"key")?.unwrap().as_slice(),
        b"acknowledged in the source"
    );
    Ok(())
}

fn execute(fault: Option<FaultInjection>) -> usize {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("source");
    let b = d.path().join("target");
    let store = Store::new(
        Group::create_image(&a, 16 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let packed_value = [9; PAGE_BYTES];
    store
        .transaction(|tx| {
            tx.put(b"key", b"acknowledged")?;
            tx.put(b"packed", &packed_value)?;
            Ok(())
        })
        .unwrap();
    store.drain(Duration::from_secs(1)).unwrap();
    let result = store.maintenance(|m| {
        let _memory = m.reserve_memory(3 << 20)?;
        m.group().inject_fault(fault)?;
        let r = m
            .group()
            .replace_device(0, &b, Some(16 << 20), |_, _| Ok(()));
        let n = m.group().io_events();
        r.map(|_| n)
    });
    let events = result.as_ref().copied().unwrap_or(0);
    drop(store);
    let active = if DeviceHeader::decode(&page(&a, 0)).is_ok() {
        &a
    } else {
        if DeviceHeader::decode(&page(&b, 0)).is_err() {
            Group::recover_replacement(&a, &b, &root(&a)).unwrap();
        }
        &b
    };
    let _header = DeviceHeader::decode(&page(active, 0)).unwrap();
    let reopened = Store::new(
        Group::open(std::slice::from_ref(active)).unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(
        reopened.get(b"key").unwrap().unwrap().as_slice(),
        b"acknowledged"
    );
    assert_eq!(
        reopened.get(b"packed").unwrap().unwrap().as_slice(),
        &packed_value
    );
    if active == &b {
        assert!(Group::open(&[a]).is_err());
    }
    events
}

#[test]
fn control_replacement_fences_source_skips_free_extents_and_rejects_target_revival() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    let store = Store::new(
        Group::create_image(&a, 256 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let payload = vec![7u8; 512 * 1024];
    let mut last = None;
    for _ in 0..140 {
        last = Some(
            store
                .transaction(|tx| {
                    let addr = tx.append_bytes(&payload)?;
                    tx.put(b"last", &addr.encode())?;
                    Ok(addr)
                })
                .unwrap(),
        );
    }
    let last = last.unwrap();
    store.drain(Duration::from_secs(2)).unwrap();
    store
        .collect_segments(|_, emit| emit(last, payload.len()))
        .unwrap();
    let tail = store.stats().unwrap().devices[0].committed_tail;
    let mut planned = None;
    let mut verified = 0;
    let copied = store
        .maintenance(|m| {
            m.group()
                .replace_device(0, &b, Some(256 << 20), |done, total| {
                    if let Some(planned) = planned {
                        assert_eq!(total, planned);
                        assert!(done > verified && done <= total);
                    } else {
                        assert_eq!(done, 0);
                        planned = Some(total);
                    }
                    verified = done;
                    Ok(())
                })
        })
        .unwrap();
    assert_eq!(planned, Some(copied.copied_bytes));
    assert_eq!(verified, copied.copied_bytes);
    assert!(copied.copied_bytes < tail / 2);
    drop(store);

    // Completed target advances and later corruption never revives the retired source.
    let store = Store::new(
        Group::open(std::slice::from_ref(&b)).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let mut read = vec![0; payload.len()];
    store.read_bytes(last, &mut read).unwrap();
    assert_eq!(read, payload);
    store
        .transaction(|tx| tx.put(b"key", b"new acknowledged"))
        .unwrap();
    drop(store);
    let f = OpenOptions::new().write(true).open(&b).unwrap();
    f.write_at(b"X", 0).unwrap();
    f.sync_all().unwrap();
    assert!(Group::recover_replacement(&a, &b, &root(&a)).is_err());
    assert!(Group::open(&[a]).is_err());
    assert!(Group::open(&[b]).is_err());
}

#[test]
fn every_replacement_write_flush_and_torn_header_recovers_an_acknowledged_root() {
    let count = execute(None);
    for action in [
        FaultAction::FailBefore,
        FaultAction::FailAfter,
        FaultAction::Tear { bytes: 17 },
    ] {
        for event in 1..=count {
            execute(Some(FaultInjection { event, action }));
        }
    }
}
