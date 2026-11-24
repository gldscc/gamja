use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use volume::{Address, Error, PAGE_BYTES, SEGMENT_BYTES, device::Group, format, page::PageRead};

const CAPACITY: u64 = 2 * 1024 * 1024;

fn paths(path: &std::path::Path) -> Vec<PathBuf> {
    vec![path.to_owned()]
}

fn raw_page(path: &std::path::Path, offset: u64) -> [u8; PAGE_BYTES] {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut page = [0; PAGE_BYTES];
    file.read_exact(&mut page).unwrap();
    page
}

#[test]
fn packing_rollback_rollover_locks_member_join_and_growth() {
    // 1. Byte packing, aligned pages, immutability, rollback, and owner lock lifetime.
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("volume.img");
        let mut group = Group::create_image(&path, CAPACITY).unwrap();
        let id = group.id();
        assert_eq!(group.generation(), 1);
        assert!(Group::open(&paths(&path)).is_err());
        assert!(Group::create_image(&path, CAPACITY).is_err());

        let before = group.snapshot_reader().unwrap();
        let a = group.append_bytes(b"first").unwrap();
        let b = group.append_bytes(b"second").unwrap();
        assert_eq!(b.offset, a.offset + 5);
        assert!(before.validate_read(a, 5).is_err());
        drop(before);

        let page = group.append_page(&[7; PAGE_BYTES]).unwrap();
        assert_eq!(page.offset as usize % PAGE_BYTES, 0);
        assert_eq!(group.commit(Some(page)).unwrap(), 2);
        let immutable = raw_page(&path, format::physical(a).unwrap());
        let old = group.snapshot_reader().unwrap();

        // Rollback discards only uncommitted ranges and keeps snapshot bounds fixed.
        let discarded = group.append_bytes(&[3; PAGE_BYTES + 17]).unwrap();
        let extra = group.append_page(&[4; PAGE_BYTES]).unwrap();
        assert_eq!(group.read_page(extra).unwrap(), [4; PAGE_BYTES]);
        group.rollback_uncommitted().unwrap();
        assert!(group.read_page(extra).is_err());
        let next = group.append_page(&[5; PAGE_BYTES]).unwrap();
        assert_eq!(next, discarded);
        assert!(old.validate_read(next, PAGE_BYTES).is_err());
        assert_eq!(old.read_page(page).unwrap(), [7; PAGE_BYTES]);
        group.commit(Some(next)).unwrap();
        assert_eq!(raw_page(&path, format::physical(a).unwrap()), immutable);
        assert_eq!(
            group.stats().devices[0].committed_tail % PAGE_BYTES as u64,
            0
        );

        // Snapshot keeps single-owner lock until dropped.
        drop(group);
        assert!(Group::open(&paths(&path)).is_err());
        drop(old);
        let group = Group::open(&paths(&path)).unwrap();
        assert_eq!(group.id(), id);
        assert_eq!(group.root(), Some(next));
        let mut data = [0; 11];
        group.read_at(a, &mut data).unwrap();
        assert_eq!(&data, b"firstsecond");
        assert_eq!(group.read_page(next).unwrap(), [5; PAGE_BYTES]);
    }

    // 2. Segments roll forward cleanly and reads never cross a segment boundary.
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("rollover.img");
        let mut group = Group::create_image(&path, format::DATA_START + 2 * SEGMENT_BYTES).unwrap();
        let mut last = None;
        for _ in 0..SEGMENT_BYTES as usize / PAGE_BYTES - 1 {
            last = Some(group.append_page(&[3; PAGE_BYTES]).unwrap());
        }
        assert_eq!(last.unwrap().segment, 0);
        let next = group.append_page(&[9; PAGE_BYTES]).unwrap();
        assert_eq!((next.segment, next.offset), (1, PAGE_BYTES as u32));
        group.commit(Some(next)).unwrap();
        drop(group);
        let group = Group::open(&paths(&path)).unwrap();
        assert_eq!(group.read_page(last.unwrap()).unwrap(), [3; PAGE_BYTES]);
        assert_eq!(group.read_page(next).unwrap(), [9; PAGE_BYTES]);
        let cross = Address {
            device: 0,
            segment: 0,
            generation: 1,
            offset: SEGMENT_BYTES as u32 - 1,
        };
        assert!(group.read_at(cross, &mut [0; 2]).is_err());
    }

    // 3. Idempotent member join, missing/foreign device rejection, and 32-member bound.
    {
        let temp = tempfile::tempdir().unwrap();
        let control = temp.path().join("control.img");
        let data = temp.path().join("data.img");
        let mut group = Group::create_image(&control, format::minimum_capacity()).unwrap();
        let first = group.append_page(&[1; PAGE_BYTES]).unwrap();
        group.commit(Some(first)).unwrap();
        assert_eq!(group.join_image(&data, CAPACITY).unwrap(), 1);
        let uuid = group.stats().devices[1].uuid;
        let generation = group.generation();
        assert_eq!(group.join_image(&data, CAPACITY).unwrap(), 1);
        assert_eq!(group.generation(), generation);
        let root = group.append_page(&[2; PAGE_BYTES]).unwrap();
        assert_eq!(root.device, 1);
        group.commit(Some(root)).unwrap();
        assert!(group.remove_device(0).is_err());
        drop(group);
        assert!(Group::open(&paths(&control)).is_err());
        let group = Group::open(&[data.clone(), control.clone()]).unwrap();
        assert_eq!(group.stats().devices[1].uuid, uuid);
        assert_eq!(group.root(), Some(root));
        drop(group);
        let other = temp.path().join("other.img");
        drop(Group::create_image(&other, CAPACITY).unwrap());
        assert!(Group::open(&[control, data, other]).is_err());

        let control32 = temp.path().join("control32");
        let mut group = Group::create_image(control32, CAPACITY).unwrap();
        for id in 1..32 {
            assert_eq!(
                group
                    .join_image(
                        temp.path().join(format!("member-{id}")),
                        format::minimum_capacity()
                    )
                    .unwrap(),
                id
            );
        }
        let extra = temp.path().join("extra");
        assert!(matches!(
            group.join_image(&extra, CAPACITY),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!extra.exists());
    }

    // 4. Growth is explicit, distinct from join, and rejects shrinking or truncated media.
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("grow.img");
        let mut group = Group::create_image(&path, format::DATA_START + 64 * 1024).unwrap();
        let root = group.append_page(&[6; PAGE_BYTES]).unwrap();
        group.commit(Some(root)).unwrap();
        assert!(group.append_bytes(&vec![2; 100 * 1024]).is_err());
        group
            .grow_image(0, format::DATA_START + 192 * 1024)
            .unwrap();
        assert!(
            group
                .join_image(&path, format::DATA_START + 448 * 1024)
                .is_err()
        );
        drop(group);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(format::DATA_START + 448 * 1024)
            .unwrap();
        let mut group = Group::open(&paths(&path)).unwrap();
        assert_eq!(
            group.stats().devices[0].capacity,
            format::DATA_START + 192 * 1024
        );
        assert_eq!(
            group.stats().devices[0].observed_capacity,
            format::DATA_START + 448 * 1024
        );
        assert!(group.append_bytes(&vec![4; 300 * 1024]).is_err());
        group.grow_device(0).unwrap();
        let data = group.append_bytes(&vec![4; 300 * 1024]).unwrap();
        group.commit(Some(root)).unwrap();
        let mut read = [0; 17];
        group.read_at(data, &mut read).unwrap();
        assert_eq!(read, [4; 17]);
        assert!(group.grow_image(0, format::DATA_START + 64 * 1024).is_err());
        drop(group);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(format::DATA_START + 64 * 1024)
            .unwrap();
        assert!(Group::open(&paths(&path)).is_err());
    }
}

#[test]
fn open_unknown_or_torn_format_never_formats_and_sparse_capacity_needs_no_segment_scan() {
    let temp = tempfile::tempdir().unwrap();
    let bad = temp.path().join("unformatted.img");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&bad)
        .unwrap();
    file.set_len(CAPACITY).unwrap();
    drop(file);
    let before = raw_page(&bad, 0);
    assert!(Group::open(&paths(&bad)).is_err());
    assert_eq!(raw_page(&bad, 0), before);
    let path = temp.path().join("large-sparse.img");
    let capacity = format::DATA_START + SEGMENT_BYTES * 4096;
    let group = Group::create_image(&path, capacity).unwrap();
    drop(group);
    let group = Group::open(&paths(&path)).unwrap();
    assert_eq!(group.stats().devices[0].capacity, capacity);
    assert_eq!(group.stats().devices[0].committed_tail, format::DATA_START);
    drop(group);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(12)).unwrap();
    file.write_all(&[1, 2, 3, 4]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let before = raw_page(&path, 0);
    assert!(Group::open(&paths(&path)).is_err());
    assert_eq!(raw_page(&path, 0), before);
}
