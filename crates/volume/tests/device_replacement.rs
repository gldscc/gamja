use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
    format::{self, DeviceHeader, Root},
};
fn page(path: &Path, at: u64) -> [u8; 4096] {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    let mut b = [0; 4096];
    file.read_exact(&mut b).unwrap();
    b
}
fn root(path: &Path) -> Root {
    format::ROOT_OFFSETS
        .iter()
        .filter_map(|at| Root::decode(&page(path, *at)).ok())
        .max_by_key(|r| r.generation)
        .unwrap()
}
fn execute(fault: Option<FaultInjection>) -> usize {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("source");
    let b = d.path().join("target");
    let store = Store::new(
        Group::create_image(&a, 128 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store
        .transaction(|tx| tx.put(b"key", b"acknowledged"))
        .unwrap();
    store.drain(std::time::Duration::from_secs(1)).unwrap();
    let result = store.maintenance(|m| {
        let _memory = m.reserve_memory(3 << 20)?;
        m.group().inject_fault(fault)?;
        let r = m
            .group()
            .replace_device(0, &b, Some(128 << 20), |_, _| Ok(()));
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
    let reopened = Store::new(
        Group::open(std::slice::from_ref(active)).unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(
        reopened.get(b"key").unwrap().unwrap().as_slice(),
        b"acknowledged"
    );
    if active == &b {
        assert!(Group::open(&[a]).is_err());
    }
    events
}
#[test]
fn control_replacement_fences_source_and_preserves_data() {
    assert!(execute(None) > 0);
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

#[test]
fn completed_target_corruption_never_revives_the_retired_source() {
    use std::os::unix::fs::FileExt;
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    let store = Store::new(
        Group::create_image(&a, 128 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
    store.drain(std::time::Duration::from_secs(1)).unwrap();
    store
        .maintenance(|m| {
            m.group()
                .replace_device(0, &b, Some(128 << 20), |_, _| Ok(()))
        })
        .unwrap();
    drop(store);
    let store = Store::new(
        Group::open(std::slice::from_ref(&b)).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store
        .transaction(|tx| tx.put(b"key", b"new acknowledged"))
        .unwrap();
    drop(store);
    let f = std::fs::OpenOptions::new().write(true).open(&b).unwrap();
    f.write_at(b"X", 0).unwrap();
    f.sync_all().unwrap();
    assert!(Group::recover_replacement(&a, &b, &root(&a)).is_err());
    assert!(Group::open(&[a]).is_err());
    assert!(Group::open(&[b]).is_err());
}

#[test]
fn replacement_does_not_materialize_free_extents_or_active_cursor_slack() {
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
                    let a = tx.append_bytes(&payload)?;
                    tx.put(b"last", &a.encode())?;
                    Ok(a)
                })
                .unwrap(),
        );
    }
    let last = last.unwrap();
    store.drain(std::time::Duration::from_secs(2)).unwrap();
    store
        .collect_segments(|_, emit| emit(last, payload.len()))
        .unwrap();
    let tail = store.stats().unwrap().devices[0].committed_tail;
    let copied = store
        .maintenance(|m| {
            m.group()
                .replace_device(0, &b, Some(256 << 20), |_, _| Ok(()))
        })
        .unwrap();
    assert!(copied.copied_bytes < tail / 2);
    drop(store);
    let store = Store::new(Group::open(&[b]).unwrap(), Limits::default()).unwrap();
    let mut read = vec![0; payload.len()];
    store.read_bytes(last, &mut read).unwrap();
    assert_eq!(read, payload);
}
