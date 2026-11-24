use std::{sync::Arc, time::Duration};
use volume::{PAGE_BYTES, SEGMENT_BYTES, Store, device::Group, format};

fn store() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(
        dir.path().join("scratch.img"),
        format::DATA_START + 5 * SEGMENT_BYTES,
    )
    .unwrap();
    (
        dir,
        Arc::new(Store::new(group, Default::default()).unwrap()),
    )
}

#[test]
fn scratch_pages_span_segments_stay_unacknowledged_on_abort_and_preserve_payload_tail() {
    // 1. Scratch requires drain, is bounded/independent, cannot mutate committed pages, and spans segments.
    {
        let (_d, store) = store();
        let mut tx = store.begin_write().unwrap();
        tx.put(b"live", b"data").unwrap();
        tx.commit().unwrap();
        let root = store.root().unwrap();
        assert!(store.maintenance(|_| Ok(())).is_err());
        store.drain(Duration::from_secs(1)).unwrap();

        // Interrupted scratch leaves root and live data unchanged.
        let aborted: volume::Result<()> = store.maintenance(|session| {
            let _scratch = session.group().scratch_pages(4, |_| Ok([3; PAGE_BYTES]))?;
            Err(volume::Error::InvalidArgument("stop before publication"))
        });
        assert!(aborted.is_err());
        assert_eq!(store.root().unwrap(), root);

        store
            .maintenance(|session| {
                let _memory = session.reserve_memory(65536)?;
                let source = session.snapshot()?;
                assert_eq!(source.get(b"live")?.unwrap().as_slice(), b"data");
                let per = (SEGMENT_BYTES / PAGE_BYTES as u64) - 1;
                let scratch = session.group().scratch_pages(per + 2, |n| {
                    let mut p = [0; PAGE_BYTES];
                    p[..8].copy_from_slice(&n.to_be_bytes());
                    Ok(p)
                })?;
                let clone = scratch.clone();
                for n in [0, per - 1, per, per + 1] {
                    assert_eq!(
                        u64::from_be_bytes(scratch.read_page(n)?[..8].try_into().unwrap()),
                        n
                    );
                }
                scratch.write_page(session.group(), per, &[8; PAGE_BYTES])?;
                assert_eq!(clone.read_page(per)?, [8; PAGE_BYTES]);
                assert!(scratch.read_page(per + 2).is_err());
                assert!(session.group().collect_segments(|_, _| Ok(())).is_err());
                drop(source);
                session.group().commit(root)?;
                assert!(
                    scratch
                        .write_page(session.group(), 0, &[7; PAGE_BYTES])
                        .is_err()
                );
                drop(scratch);
                assert!(session.group().collect_segments(|_, _| Ok(())).is_err());
                drop(clone);
                assert!(
                    session
                        .group()
                        .collect_segments(|_, _| Ok(()))?
                        .free_segments
                        > 0
                );
                Ok(())
            })
            .unwrap();
    }

    // 2. Metadata rewrite keeps the live payload tail appendable across repeated collections.
    let (_dir, store) = store();
    let first = store.transaction(|tx| tx.append_bytes(b"keep")).unwrap();
    store.drain(Duration::from_secs(1)).unwrap();
    for round in 0..4u8 {
        store
            .maintenance(|session| {
                let scratch = session.group().scratch_pages(1, |_| Ok([0; PAGE_BYTES]))?;
                session.group().seal_metadata_segments()?;
                let next = session.group().append_bytes(&[round; 8])?;
                assert_eq!(next.segment, first.segment);
                let tree = volume::tree::Tree::empty().insert(session.group(), b"key", &[round])?;
                drop(scratch);
                session.group().commit(tree.root())?;
                session.group().collect_segments(|_, mark| {
                    mark(first, 4)?;
                    mark(next, 8)
                })?;
                Ok(())
            })
            .unwrap();
    }
}
