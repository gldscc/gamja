use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
use volume::{
    Error, PAGE_BYTES,
    device::{FaultAction, FaultInjection, Group},
    format::{self, Witness},
    page::PageRead,
};

const CAPACITY: u64 = 1024 * 1024;

fn page(path: &Path, offset: u64) -> [u8; PAGE_BYTES] {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut page = [0; PAGE_BYTES];
    file.read_exact(&mut page).unwrap();
    page
}

fn corrupt(path: &Path, offset: u64) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut byte = [0; 1];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 1;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn acknowledged_superblock_corruption_is_detected_instead_of_rolling_back() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("volume.img");
    let mut group = Group::create_image(&path, CAPACITY).unwrap();
    let root = group.append_page(&[7; PAGE_BYTES]).unwrap();
    group.commit(Some(root)).unwrap();
    drop(group);
    corrupt(&path, format::ROOT_OFFSETS[1] + 80);
    assert!(matches!(Group::open(&[path]), Err(Error::Corruption(_))));
}

#[test]
fn one_damaged_witness_is_repaired_without_losing_the_acknowledged_generation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("volume.img");
    let mut group = Group::create_image(&path, CAPACITY).unwrap();
    let root = group.append_page(&[8; PAGE_BYTES]).unwrap();
    group.commit(Some(root)).unwrap();
    drop(group);
    corrupt(&path, format::WITNESS_BANKS[1][0] + 70);
    let group = Group::open(std::slice::from_ref(&path)).unwrap();
    assert_eq!(group.generation(), 2);
    assert_eq!(group.root(), Some(root));
    drop(group);
    for offset in format::WITNESS_BANKS[1] {
        assert_eq!(Witness::decode(&page(&path, offset)).unwrap().generation, 2);
    }
}

#[test]
fn failed_data_flush_payload_faults_and_member_retry_preserve_acknowledged_state() {
    // 1. Failed data flush cannot publish a new root and keeps old snapshots readable.
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("flush.img");
        let mut group = Group::create_image(&path, CAPACITY).unwrap();
        let old = group.append_page(&[3; PAGE_BYTES]).unwrap();
        group.commit(Some(old)).unwrap();
        let snapshot = group.snapshot_reader().unwrap();
        let new = group.append_page(&[4; PAGE_BYTES]).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event: 2,
                action: FaultAction::FailBefore,
            }))
            .unwrap();
        assert!(group.commit(Some(new)).is_err());
        assert!(group.is_fenced());
        assert_eq!(snapshot.read_page(old).unwrap(), [3; PAGE_BYTES]);
        assert!(snapshot.validate_read(new, PAGE_BYTES).is_err());
        drop(snapshot);
        drop(group);
        let group = Group::open(&[path]).unwrap();
        assert_eq!(group.root(), Some(old));
        assert_eq!(group.generation(), 2);
    }

    // 2. Coalesced payload write faults (FailBefore, FailAfter, Tear) fence and never publish partials.
    for action in [
        FaultAction::FailBefore,
        FaultAction::FailAfter,
        FaultAction::Tear { bytes: 777 },
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("payload.img");
        let mut group = Group::create_image(&path, CAPACITY).unwrap();
        let old = group.append_page(&[19; PAGE_BYTES]).unwrap();
        group.commit(Some(old)).unwrap();
        group
            .inject_fault(Some(FaultInjection { event: 1, action }))
            .unwrap();
        assert!(group.append_bytes(&[23; 4 * PAGE_BYTES]).is_err());
        assert!(group.is_fenced());
        assert!(group.commit(None).is_err());
        drop(group);
        let group = Group::open(&[path]).unwrap();
        assert_eq!(group.root(), Some(old));
        assert_eq!(group.generation(), 2);
        assert_eq!(group.read_page(old).unwrap(), [19; PAGE_BYTES]);
    }

    // 3. Prepared member join retry preserves UUID across activation/publication faults.
    for fault in [
        FaultInjection {
            event: 3 + format::BANK_PAGES,
            action: FaultAction::FailAfter,
        },
        FaultInjection {
            event: 10 + format::BANK_PAGES,
            action: FaultAction::Tear { bytes: 777 },
        },
    ] {
        let temp = tempfile::tempdir().unwrap();
        let control = temp.path().join("control.img");
        let member = temp.path().join("member.img");
        let mut group = Group::create_image(&control, CAPACITY).unwrap();
        group.inject_fault(Some(fault)).unwrap();
        assert!(group.join_image(&member, CAPACITY).is_err());
        let uuid = group.stats().devices[1].uuid;
        drop(group);
        let members = if fault.event == 3 + format::BANK_PAGES {
            vec![control.clone()]
        } else {
            vec![control.clone(), member.clone()]
        };
        let mut group = Group::open(&members).unwrap();
        assert_eq!(group.join_image(&member, CAPACITY).unwrap(), 1);
        assert_eq!(group.stats().devices[1].uuid, uuid);
        assert_eq!(group.generation(), 2);
        drop(group);
        let group = Group::open(&[control, member]).unwrap();
        assert_eq!(group.stats().devices.len(), 2);
    }

    // 4. Unacknowledged growth never silently changes logical capacity.
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("grow.img");
        let mut group = Group::create_image(&path, CAPACITY).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::Tear { bytes: 777 },
            }))
            .unwrap();
        assert!(group.grow_image(0, 2 * CAPACITY).is_err());
        drop(group);
        let mut group = Group::open(&[path]).unwrap();
        assert_eq!(group.stats().devices[0].capacity, CAPACITY);
        assert_eq!(group.stats().devices[0].observed_capacity, 2 * CAPACITY);
        group.grow_device(0).unwrap();
        assert_eq!(group.stats().devices[0].capacity, 2 * CAPACITY);
    }
}
