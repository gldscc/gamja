use super::*;
use std::os::unix::fs::FileExt;

#[test]
fn segment_header_cache_bounds_retirement_and_failed_verification() {
    // 1. Alternating segment validation caches each header once, enforces bounds, and never caches failed headers.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("headers.img");
        let mut group = Group::create_image(&path, 4 << 30).unwrap();
        let btree_base = group.block_container().btree_window().0;
        let data = group.append_bytes(b"data").unwrap();
        let metadata = group.append_page(&[7; PAGE_BYTES]).unwrap();
        assert_ne!(data.segment, metadata.segment);
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        reader.validate_read(data, 4).unwrap();
        reader.validate_read(metadata, PAGE_BYTES).unwrap();
        reader.inner.devices[0].cache.clear();
        let before = io::read_syscalls();
        for _ in 0..32 {
            reader.validate_read(data, 4).unwrap();
            reader.validate_read(metadata, PAGE_BYTES).unwrap();
        }
        assert_eq!(io::read_syscalls() - before, 2);
        assert!(
            reader
                .validate_read(
                    Address {
                        generation: 0,
                        ..data
                    },
                    1
                )
                .is_err()
        );
        assert!(
            reader
                .validate_read(
                    Address {
                        generation: data.generation + 1,
                        ..data
                    },
                    1
                )
                .is_err()
        );
        let pending = group.append_bytes(b"pending").unwrap();
        assert!(reader.validate_read(pending, 7).is_err());
        group.rollback_uncommitted().unwrap();
        assert_eq!(group.append_bytes(b"reused!").unwrap(), pending);
        assert!(reader.validate_read(pending, 7).is_err());

        // Corrupt metadata header on disk: failed check never memoizes or evicts verified data identity.
        reader.inner.devices[0].cache.clear();
        reader.validate_read(data, 4).unwrap();
        let offset = btree_base + format::DATA_START + metadata.segment * SEGMENT_BYTES;
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[255], offset).unwrap();
        let before = io::read_syscalls();
        for _ in 0..2 {
            assert!(matches!(
                reader.validate_read(metadata, PAGE_BYTES),
                Err(Error::Corruption(_))
            ));
            reader.validate_read(data, 4).unwrap();
        }
        assert_eq!(io::read_syscalls() - before, 2);
        assert!(
            std::mem::size_of::<ReadDevice>() * format::MAX_DEVICES + 512
                <= crate::budget::VIEW_BYTES
        );
        assert_eq!(
            std::mem::size_of::<SegmentHeaderCache>(),
            std::mem::size_of::<usize>()
        );
    }

    // 2. Reused segment cannot retain old header proof after cursor retirement.
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("reuse-header.img"), 16 << 20).unwrap();
    let store = crate::Store::new(group, crate::Limits::default()).unwrap();
    store.drain(std::time::Duration::from_secs(1)).unwrap();
    store
        .maintenance(|session| {
            let group = session.group();
            let old = group.append_bytes(b"old")?;
            group.commit(None)?;
            group.collect_segments(|_, _| Ok(()))?;
            let current = group.append_bytes(b"new")?;
            assert_eq!(current.segment, old.segment);
            assert_ne!(current.generation, old.generation);
            group.commit(None)?;
            assert!(group.retire_data_segment(current)?);
            let mut bytes = [0; 3];
            assert!(matches!(
                group.read_at(old, &mut bytes),
                Err(Error::Corruption(_))
            ));
            group.read_at(current, &mut bytes)?;
            assert_eq!(&bytes, b"new");
            Ok(())
        })
        .unwrap();
    // 3. Multi-segment (>16 segments) SnapshotReader validation warms once and hits with 0 syscalls.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("multi-segment-headers.img");
    let mut group =
        Group::create_image(&path, 8 * (format::DATA_START + 24 * SEGMENT_BYTES)).unwrap();
    group.mode.maintenance = true;
    let mut addrs = Vec::with_capacity(20);
    for idx in 0..20u8 {
        let addr = group.append_bytes(&[idx; 16]).unwrap();
        addrs.push(addr);
        if idx < 19 {
            group.retire_data_segment(addr).unwrap();
        }
    }
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();
    reader.inner.devices[0].cache.clear();
    let warm_before = io::read_syscalls();
    for &addr in &addrs {
        reader.validate_read(addr, 16).unwrap();
    }
    // 20 segment headers + 1 allocation inventory page on cold cache.
    assert_eq!(io::read_syscalls() - warm_before, 21);
    let cached_before = io::read_syscalls();
    for _ in 0..8 {
        for &addr in &addrs {
            reader.validate_read(addr, 16).unwrap();
        }
    }
    assert_eq!(io::read_syscalls() - cached_before, 0);
}
