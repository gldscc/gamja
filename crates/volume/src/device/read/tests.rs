use super::*;
use std::os::unix::fs::FileExt;

#[test]
fn segment_header_cache_bounds_retirement_and_failed_verification() {
    // 1. Alternating segment validation caches each header once, enforces bounds, and never caches failed headers.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("headers.img");
        let mut group = Group::create_image(&path, format::DATA_START + 4 * SEGMENT_BYTES).unwrap();
        let data = group.append_bytes(b"data").unwrap();
        let metadata = group.append_page(&[7; PAGE_BYTES]).unwrap();
        assert_ne!(data.segment, metadata.segment);
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        reader.validate_read(data, 4).unwrap();
        reader.validate_read(metadata, PAGE_BYTES).unwrap();
        *reader.inner.devices[0].cache.lock().unwrap() = HeaderEntries::default();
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
        *reader.inner.devices[0].cache.lock().unwrap() = HeaderEntries::default();
        reader.validate_read(data, 4).unwrap();
        let offset = format::DATA_START + metadata.segment * SEGMENT_BYTES;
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
        assert_eq!(std::mem::size_of::<HeaderEntries>(), 32);
    }

    // 2. Reused segment cannot retain old header proof after cursor retirement.
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("reuse-header.img"), 2 << 20).unwrap();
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
    let mut entries = HeaderEntries::default();
    entries.insert((5, 1));
    entries.insert((6, 1));
    entries.insert((5, 2));
    assert!(!entries.touch((5, 1)));
    entries.insert((5, 3));
    assert!(!entries.touch((5, 2)));
    assert!(entries.touch((6, 1)));
    entries.insert((0, 0));
    assert!(!entries.touch((0, 0)));
}
