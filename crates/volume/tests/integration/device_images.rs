use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use volume::{Address, Error, PAGE_BYTES, SEGMENT_BYTES, device::Group, format, page::PageRead};

const CAPACITY: u64 = 16 * 1024 * 1024;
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
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("volume.img");
        let mut group = Group::create_image(&path, CAPACITY).unwrap();
        let id = group.id();
        assert!(
            group.generation() == 1
                && Group::open(&paths(&path)).is_err()
                && Group::create_image(&path, CAPACITY).is_err()
        );

        let before = group.snapshot_reader().unwrap();
        let (a, b) = (
            group.append_bytes(b"first").unwrap(),
            group.append_bytes(b"second").unwrap(),
        );
        assert!(b.offset == a.offset + 5 && before.validate_read(a, 5).is_err());
        drop(before);

        let page = group.append_page(&[7; PAGE_BYTES]).unwrap();
        assert!(
            (page.offset as usize).is_multiple_of(PAGE_BYTES)
                && group.commit(Some(page)).unwrap() == 2
        );
        let (immutable, old) = (
            raw_page(&path, format::physical(a).unwrap()),
            group.snapshot_reader().unwrap(),
        );

        let discarded = group.append_bytes(&[3; PAGE_BYTES + 17]).unwrap();
        let extra = group.append_page(&[4; PAGE_BYTES]).unwrap();
        assert_eq!(group.read_page(extra).unwrap(), [4; PAGE_BYTES]);
        group.rollback_uncommitted().unwrap();
        assert!(group.read_page(extra).is_err());
        let next = group.append_page(&[5; PAGE_BYTES]).unwrap();
        assert!(
            next == discarded
                && old.validate_read(next, PAGE_BYTES).is_err()
                && old.read_page(page).unwrap() == [7; PAGE_BYTES]
        );
        group.commit(Some(next)).unwrap();
        assert!(
            raw_page(&path, format::physical(a).unwrap()) == immutable
                && group.stats().devices[0]
                    .committed_tail
                    .is_multiple_of(PAGE_BYTES as u64)
        );

        drop(group);
        assert!(Group::open(&paths(&path)).is_err());
        drop(old);
        let group = Group::open(&paths(&path)).unwrap();
        assert!(group.id() == id && group.root() == Some(next));
        let mut data = [0; 11];
        group.read_at(a, &mut data).unwrap();
        assert!(&data == b"firstsecond" && group.read_page(next).unwrap() == [5; PAGE_BYTES]);
    }
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("rollover.img");
        let mut group =
            Group::create_image(&path, 16 * (format::DATA_START + 2 * SEGMENT_BYTES)).unwrap();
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
        assert_eq!(
            (
                group.read_page(last.unwrap()).unwrap(),
                group.read_page(next).unwrap()
            ),
            ([3; PAGE_BYTES], [9; PAGE_BYTES])
        );
        let cross = Address {
            device: 0,
            segment: 0,
            generation: 1,
            offset: SEGMENT_BYTES as u32 - 1,
        };
        assert!(group.read_at(cross, &mut [0; 2]).is_err());
    }
    {
        let temp = tempfile::tempdir().unwrap();
        let (control, data) = (
            temp.path().join("control.img"),
            temp.path().join("data.img"),
        );
        let mut group = Group::create_image(&control, 16 << 20).unwrap();
        let cap0 = group.stats().devices[0].capacity;
        let fill = (cap0 - format::DATA_START - 2 * PAGE_BYTES as u64) as usize;
        group.append_bytes(&vec![1; fill]).unwrap();
        let first = group.append_page(&[1; PAGE_BYTES]).unwrap();
        group.commit(Some(first)).unwrap();
        assert_eq!(group.join_image(&data, CAPACITY).unwrap(), 1);
        let (uuid, generation) = (group.stats().devices[1].uuid, group.generation());
        assert_eq!(
            (
                group.join_image(&data, CAPACITY).unwrap(),
                group.generation()
            ),
            (1, generation)
        );
        let root = group.append_page(&[2; PAGE_BYTES]).unwrap();
        assert_eq!(root.device, 1);
        group.commit(Some(root)).unwrap();
        assert!(group.remove_device(0).is_err());
        drop(group);
        assert!(Group::open(&paths(&control)).is_err());
        let group = Group::open(&[data.clone(), control.clone()]).unwrap();
        assert_eq!(
            (group.stats().devices[1].uuid, group.root()),
            (uuid, Some(root))
        );
        drop(group);
        let other = temp.path().join("other.img");
        drop(Group::create_image(&other, CAPACITY).unwrap());
        assert!(Group::open(&[control, data, other]).is_err());

        let mut group = Group::create_image(temp.path().join("control32"), CAPACITY).unwrap();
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
        assert!(
            matches!(
                group.join_image(&extra, CAPACITY),
                Err(Error::ResourceExhausted(_))
            ) && !extra.exists()
        );
    }
    let temp = tempfile::tempdir().unwrap();
    let control = temp.path().join("grow-control.img");
    let path = temp.path().join("grow-member.img");
    let mut group = Group::create_image(&control, CAPACITY).unwrap();
    assert!(group.grow_image(0, CAPACITY * 2).is_err());
    assert_eq!(
        group
            .join_image(&path, format::DATA_START + 64 * 1024)
            .unwrap(),
        1
    );
    let root = group.append_page(&[6; PAGE_BYTES]).unwrap();
    group.commit(Some(root)).unwrap();
    group
        .grow_image(1, format::DATA_START + 192 * 1024)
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
    let mut group = Group::open(&[control.clone(), path.clone()]).unwrap();
    assert_eq!(
        (
            group.stats().devices[1].capacity,
            group.stats().devices[1].observed_capacity
        ),
        (
            format::DATA_START + 192 * 1024,
            format::DATA_START + 448 * 1024
        )
    );
    group.grow_device(1).unwrap();
    let data = group.append_bytes(&vec![4; 300 * 1024]).unwrap();
    group.commit(Some(root)).unwrap();
    let mut read = [0; 17];
    group.read_at(data, &mut read).unwrap();
    assert_eq!(read, [4; 17]);
    assert!(group.grow_image(1, format::DATA_START + 64 * 1024).is_err());
    drop(group);
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(format::DATA_START + 64 * 1024)
        .unwrap();
    assert!(Group::open(&[control, path]).is_err());
}

#[test]
fn open_unknown_or_torn_format_never_formats_and_sparse_capacity_needs_no_segment_scan() {
    let temp = tempfile::tempdir().unwrap();
    let bad = temp.path().join("unformatted.img");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&bad)
        .unwrap()
        .set_len(CAPACITY)
        .unwrap();
    let before = raw_page(&bad, 0);
    assert!(Group::open(&paths(&bad)).is_err() && raw_page(&bad, 0) == before);

    let (path, capacity) = (
        temp.path().join("large-sparse.img"),
        format::DATA_START + SEGMENT_BYTES * 4096,
    );
    let expected_btree = Group::create_image(&path, capacity)
        .unwrap()
        .block_container()
        .btree_window()
        .1;
    let group = Group::open(&paths(&path)).unwrap();
    assert_eq!(
        (
            group.stats().devices[0].capacity,
            group.stats().devices[0].committed_tail
        ),
        (expected_btree, format::DATA_START)
    );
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
    assert!(Group::open(&paths(&path)).is_err() && raw_page(&path, 0) == before);
}
