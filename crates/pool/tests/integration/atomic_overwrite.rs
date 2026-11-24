use filesystem::model::{EntryCondition, Kind, SetAttributes};
use model::*;
use pool::Pool;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
const BLOCK: usize = 65536;
fn read(fs: &pool::Files, inode: u64) -> Vec<u8> {
    let mut bytes = vec![0; fs.getattr(inode).unwrap().size as usize];
    let count = fs.read(inode, 0, &mut bytes).unwrap();
    assert_eq!(count, bytes.len());
    bytes
}
#[test]
fn complete_block_overwrite_needs_no_previous_payload_but_partial_write_still_validates_it() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("overwrite.img");
    let pool = Pool::create_image(&image, 32 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let inode = fs
        .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 0, &vec![7; BLOCK]).unwrap();
    let mut receipt = None;
    {
        let snapshot = pool.raw_store().snapshot().unwrap();
        pool::roots::visit_live_receipts(&snapshot, &mut |root| {
            if root.receipt.dataset_id == DatasetId(7) {
                receipt = Some(root.receipt);
            }
            Ok(())
        })
        .unwrap();
    }
    let receipt = receipt.unwrap();
    let blob = pool.blob();
    let mut manifest = blob.manifest(&receipt).unwrap();
    let chunk = manifest.next_chunk().unwrap().unwrap();
    let locator = manifest.locator(chunk.handle).unwrap();
    drop(manifest);
    drop(blob);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .unwrap();
    let offset =
        volume::format::physical(locator.address).unwrap() + u64::from(locator.stored_bytes) - 1;
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let before = pool.raw_store().generation().unwrap();
    assert!(fs.write(inode, 1, b"partial").is_err());
    assert_eq!(pool.raw_store().generation().unwrap(), before);
    assert_eq!(fs.write(inode, 0, &vec![9; BLOCK]).unwrap(), BLOCK);
    assert_eq!(read(&fs, inode), vec![9; BLOCK]);
    drop(fs);
    drop(pool);
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), false).unwrap();
    assert_eq!(read(&fs, inode), vec![9; BLOCK]);
}
#[test]
fn full_base_overlay_partial_patch_truncate_and_reextension_keep_unmodified_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("base.img");
    let pool = Pool::create_image(&image, 32 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let bytes = (0..3 * BLOCK + 17)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let inode = fs
        .replace_object(
            1,
            "base",
            &mut Cursor::new(&bytes),
            EntryCondition::Missing,
            &[],
        )
        .unwrap()
        .0
        .inode;
    fs.write(inode, BLOCK as u64, &vec![9; BLOCK]).unwrap();
    let mut expected = bytes.clone();
    expected[BLOCK..2 * BLOCK].fill(9);
    assert_eq!(read(&fs, inode), expected);
    fs.write(inode, (BLOCK + 1) as u64, b"partial").unwrap();
    expected[BLOCK + 1..BLOCK + 8].copy_from_slice(b"partial");
    assert_eq!(read(&fs, inode), expected);
    fs.setattr(
        inode,
        &SetAttributes {
            size: Some((BLOCK + 5) as u64),
            ..Default::default()
        },
    )
    .unwrap();
    fs.setattr(
        inode,
        &SetAttributes {
            size: Some(bytes.len() as u64),
            ..Default::default()
        },
    )
    .unwrap();
    expected[BLOCK + 5..].fill(0);
    assert_eq!(read(&fs, inode), expected);
    fs.write(inode, BLOCK as u64, &vec![4; BLOCK]).unwrap();
    expected[BLOCK..2 * BLOCK].fill(4);
    assert_eq!(read(&fs, inode), expected);
    drop(fs);
    drop(pool);
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    assert_eq!(
        read(&pool.filesystem(DatasetId(7), false).unwrap(), inode),
        expected
    );
}

#[test]
fn paired_blocks_publish_one_root_two_changes_and_survive_reopen_and_gc() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pair.img");
    let pool = Pool::create_image(&image, 320 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let inode = fs
        .create_node(1, "pair", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let before = fs.getattr(inode).unwrap();
    let root = pool.raw_store().generation().unwrap();
    let first = vec![11; BLOCK];
    let second = vec![22; BLOCK];
    assert_eq!(
        fs.write_pair(inode, (2 * BLOCK) as u64, &first, 0, &second)
            .unwrap(),
        Some([BLOCK; 2])
    );
    assert_eq!(pool.raw_store().generation().unwrap(), root + 1);
    let after = fs.getattr(inode).unwrap();
    assert_eq!(after.change, before.change + 2);
    assert_eq!(after.generation, before.generation);
    let mut expected = second;
    expected.extend(vec![0; BLOCK]);
    expected.extend(first);
    assert_eq!(read(&fs, inode), expected);
    assert!(pool.raw_store().budget_stats().peak_bytes <= pool.raw_store().limits().memory_bytes);
    drop(fs);
    drop(pool);
    let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), false).unwrap();
    assert_eq!(read(&fs, inode), expected);
    assert_eq!(fs.getattr(inode).unwrap().change, before.change + 2);
    drop(fs);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    drop(pool);
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    assert_eq!(
        read(&pool.filesystem(DatasetId(7), false).unwrap(), inode),
        expected
    );
}

#[test]
fn four_block_root_failures_fence_and_reopen_all_blocks_together() {
    use volume::device::{FaultAction, FaultInjection};
    fn fixture(path: &std::path::Path) -> (Pool, std::sync::Arc<pool::Files>, [u64; 2]) {
        let pool = Pool::create_image(path, 32 << 20, volume::Limits::default()).unwrap();
        let fs = pool.filesystem(DatasetId(7), true).unwrap();
        let inodes = ["first", "second"].map(|name| {
            let inode = fs
                .create_node(1, name, Kind::File, &SetAttributes::default(), None)
                .unwrap();
            fs.write(inode, 0, &vec![7; 2 * BLOCK]).unwrap();
            inode
        });
        {
            let store = pool.raw_store();
            let mut tx = store.begin_write().unwrap();
            tx.inject_fault(None).unwrap();
            tx.abort().unwrap();
        }
        (pool, fs, inodes)
    }
    let dir = tempfile::tempdir().unwrap();
    let (pool, fs, inodes) = fixture(&dir.path().join("measure.img"));
    let buffers: Vec<_> = (8..12).map(|b| vec![b; BLOCK]).collect();
    let writes: Vec<_> = buffers
        .iter()
        .enumerate()
        .map(|(i, b)| (inodes[i / 2], ((i % 2) * BLOCK) as u64, b.as_slice()))
        .collect();
    let prepared = fs.prepare_write_group(&writes).unwrap().unwrap();
    fs.publish_prepared(prepared).unwrap();
    drop(fs);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    let events = pool
        .raw_store()
        .maintenance(|session| Ok(session.group().io_events()))
        .unwrap()
        - 5;
    drop(pool);
    for (event, action, witness_started) in [
        (events - 4, FaultAction::FailBefore, false),
        (events - 3, FaultAction::FailAfter, false),
        (events - 2, FaultAction::FailAfter, true),
        (events, FaultAction::FailAfter, true),
    ] {
        let path = dir.path().join(format!("fault-{event}.img"));
        let (pool, fs, reopened_inodes) = fixture(&path);
        assert_eq!(reopened_inodes, inodes);
        let before = inodes.map(|inode| fs.getattr(inode).unwrap());
        {
            let store = pool.raw_store();
            let mut tx = store.begin_write().unwrap();
            tx.inject_fault(Some(FaultInjection { event, action }))
                .unwrap();
            tx.abort().unwrap();
        }
        let prepared = fs.prepare_write_group(&writes).unwrap().unwrap();
        let result = fs.publish_prepared(prepared);
        assert!(result.is_err());
        if witness_started {
            assert!(matches!(
                result,
                Err(filesystem::model::Error::Storage(Error::OutcomeUnknown(_)))
            ));
        }
        assert!(pool.raw_store().is_fenced());
        drop(fs);
        drop(pool);
        let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
        let fs = pool.filesystem(DatasetId(7), false).unwrap();
        let bytes: Vec<_> = inodes
            .into_iter()
            .flat_map(|inode| read(&fs, inode))
            .collect();
        if !witness_started {
            assert_eq!(bytes, vec![7; 4 * BLOCK]);
        }
        let mut new = vec![8; BLOCK];
        new.extend(vec![9; BLOCK]);
        new.extend(vec![10; BLOCK]);
        new.extend(vec![11; BLOCK]);
        assert!(
            bytes == vec![7; 4 * BLOCK] || bytes == new,
            "never expose only one block"
        );
        for (inode, previous) in inodes.into_iter().zip(before) {
            assert_eq!(
                fs.getattr(inode).unwrap().change,
                previous.change + if bytes == new { 2 } else { 0 }
            );
        }
    }
}

fn four_cut_blocks() -> Vec<Vec<u8>> {
    // The normal FastCDC strict-mask cut occurs14bytes beyond MIN on this suffix.
    // The ignored MIN-byte prefixes stay different: this creates16 novel chunks, not dedup hits.
    const CUT: [u8; 32] = [
        30, 64, 51, 126, 38, 235, 184, 181, 119, 61, 204, 132, 100, 128, 22, 190, 229, 154, 108,
        85, 161, 194, 43, 158, 86, 54, 250, 255, 144, 149, 192, 206,
    ];
    let mut unique = std::collections::BTreeSet::new();
    (0u8..4)
        .map(|seed| {
            let mut bytes = vec![0; BLOCK];
            blake3::Hasher::new()
                .update(&[seed])
                .finalize_xof()
                .fill(&mut bytes);
            for cut in 0..3 {
                let start = cut * (blob::chunking::MIN_BYTES + 14) + blob::chunking::MIN_BYTES;
                bytes[start..start + CUT.len()].copy_from_slice(&CUT);
            }
            let mut count = 0;
            blob::chunking::slice(&bytes, |chunk| {
                count += 1;
                assert!(unique.insert(ChunkId::from_bytes(chunk).0));
                Ok(())
            })
            .unwrap();
            assert_eq!(count, 4, "exercise the real maximum chunks per64KiB");
            bytes
        })
        .collect()
}

#[test]
fn four_novel_four_chunk_blocks_fit_existing_limits_and_survive_gc_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("four.img");
    let limits = volume::Limits::default();
    assert_eq!(limits.max_write_operations, 512);
    assert_eq!(limits.max_write_bytes, 4 << 20);
    let pool = Pool::create_image(&path, 320 << 20, limits.clone()).unwrap();
    let files = pool.filesystem(DatasetId(77), true).unwrap();
    assert_eq!(files.max_atomic_write_blocks(), Some(4));
    let inode = files
        .create_node(1, "four", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let before = files.getattr(inode).unwrap();
    let generation = pool.raw_store().generation().unwrap();
    let buffers = four_cut_blocks();
    let writes: Vec<_> = buffers
        .iter()
        .enumerate()
        .map(|(i, b)| ((i * BLOCK) as u64, b.as_slice()))
        .collect();
    let raw = files
        .reserve_write_buffer(buffers.iter().map(Vec::capacity).sum::<usize>() + 4096)
        .unwrap()
        .unwrap();
    assert_eq!(
        files.write_batch(inode, &writes).unwrap(),
        Some(vec![BLOCK; 4])
    );
    assert_eq!(pool.raw_store().generation().unwrap(), generation + 1);
    assert_eq!(files.getattr(inode).unwrap().change, before.change + 4);
    let expected: Vec<_> = buffers.iter().flatten().copied().collect();
    assert_eq!(read(&files, inode), expected);
    assert!(pool.raw_store().budget_stats().peak_bytes <= limits.memory_bytes);
    drop(writes);
    drop(buffers);
    drop(raw);
    drop(files);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    drop(pool);
    let pool = Pool::open(&[path], limits).unwrap();
    assert_eq!(
        read(&pool.filesystem(DatasetId(77), false).unwrap(), inode),
        expected
    );
}

#[test]
fn prepared_write_group_checks_each_inode_and_shares_one_durable_cut() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("write-group.img");
    let limits = volume::Limits::default();
    let pool = Pool::create_image(&path, 256 << 20, limits.clone()).unwrap();
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let inodes = ["first", "second"].map(|name| {
        fs.create_node(1, name, Kind::File, &SetAttributes::default(), None)
            .unwrap()
    });
    let initial = [vec![1; BLOCK], vec![2; BLOCK]];
    let update = [vec![3; BLOCK], vec![4; BLOCK]];
    let writes = [
        (inodes[1], 0, update[1].as_slice()),
        (inodes[0], 0, update[0].as_slice()),
    ];
    let store = pool.raw_store();
    let before = store.telemetry().commit.io.flush_calls;
    for (inode, bytes) in inodes.iter().zip(&initial) {
        fs.write(*inode, 0, bytes).unwrap();
    }
    let separate = store.telemetry().commit.io.flush_calls - before;
    let prepared = fs.prepare_write_group(&writes).unwrap().unwrap();
    let before_denial = store.generation().unwrap();
    let refused = fs.publish_prepared_group_checked(prepared, |inode, _| {
        if inode == inodes[0] {
            Err(filesystem::model::Error::Permission)
        } else {
            Ok(())
        }
    });
    assert!(
        matches!(refused, Err(filesystem::PreparedGroupError::Rejected {
        inode, error: filesystem::model::Error::Permission
    }) if inode == inodes[0])
    );
    assert_eq!(store.generation().unwrap(), before_denial);
    assert_eq!(inodes.map(|inode| read(&fs, inode)), initial);

    let prepared = fs.prepare_write_group(&writes).unwrap().unwrap();
    fs.rename(1, "first", 1, "renamed").unwrap();
    let before = store.telemetry().commit.io.flush_calls;
    let generation = store.generation().unwrap();
    assert_eq!(fs.publish_prepared(prepared).unwrap(), vec![BLOCK; 2]);
    assert_eq!(store.generation().unwrap(), generation + 1);
    let grouped = store.telemetry().commit.io.flush_calls - before;
    // Each banked commit performs one payload flush and one witness flush on all platforms
    // (including Linux O_DIRECT + io_uring linked witness write+fsync batches).
    assert_eq!((separate, grouped), (4, 2));
    assert_eq!(fs.lookup(1, "renamed").unwrap(), inodes[0]);
    assert_eq!(inodes.map(|inode| read(&fs, inode)), update);
    drop(fs);
    drop(store);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    drop(pool);
    let pool = Pool::open(&[path], limits).unwrap();
    let fs = pool.filesystem(DatasetId(7), false).unwrap();
    assert_eq!(inodes.map(|inode| read(&fs, inode)), update);
}

#[test]
fn prepared_full_blocks_refresh_prior_dedup_rebase_latest_inode_and_keep_checks_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prepared.img");
    let pool = Pool::create_image(&path, 320 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let a = fs
        .create_node(1, "a", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let b = fs
        .create_node(1, "b", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let data = four_cut_blocks();
    let writes: Vec<_> = data
        .iter()
        .enumerate()
        .map(|(i, b)| ((i * BLOCK) as u64, b.as_slice()))
        .collect();
    fs.write(a, 0, &vec![99; 6 * BLOCK]).unwrap();
    let root = pool.raw_store().generation().unwrap();
    let prepared = fs.prepare_batch(a, &writes).unwrap().unwrap();
    assert_eq!(
        pool.raw_store().generation().unwrap(),
        root,
        "prepare has no persistent effects"
    );
    assert_eq!(
        pool.raw_store().activity().read_views,
        1,
        "one owned snapshot protects all prepared locators"
    );
    // This earlier publication installs the same chunks after the preparation snapshot.
    fs.write_batch(b, &writes).unwrap().unwrap();
    let root = pool.raw_store().generation().unwrap();
    fs.rename(1, "a", 1, "renamed").unwrap();
    fs.setattr(
        a,
        &SetAttributes {
            size: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    let root_after_mutations = pool.raw_store().generation().unwrap();
    assert!(root_after_mutations > root);
    assert_eq!(fs.publish_prepared(prepared).unwrap(), vec![BLOCK; 4]);
    assert_eq!(
        pool.raw_store().generation().unwrap(),
        root_after_mutations + 1
    );
    let mut expected: Vec<_> = data.iter().flatten().copied().collect();
    fs.setattr(
        a,
        &SetAttributes {
            size: Some((6 * BLOCK) as u64),
            ..Default::default()
        },
    )
    .unwrap();
    expected.resize(6 * BLOCK, 0); // Truncated old blocks must not reappear on re-extension.
    assert_eq!(read(&fs, a), expected);
    assert_eq!(fs.lookup(1, "renamed").unwrap(), a);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    let prepared = fs.prepare_batch(a, &writes[..2]).unwrap().unwrap();
    fs.setattr(
        a,
        &SetAttributes {
            mode: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    let root = pool.raw_store().generation().unwrap();
    assert!(matches!(
        fs.publish_prepared_checked(prepared, |attrs| if attrs.mode & 0o200 == 0 {
            Err(filesystem::model::Error::Permission)
        } else {
            Ok(())
        }),
        Err(filesystem::model::Error::Permission)
    ));
    assert_eq!(pool.raw_store().generation().unwrap(), root);
    assert_eq!(read(&fs, a), expected);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    drop(fs);
    drop(pool);
    let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
    assert_eq!(
        read(&pool.filesystem(DatasetId(7), false).unwrap(), a),
        expected
    );
}

#[test]
fn prepared_snapshot_pin_blocks_drain_until_drop_and_small_view_limits_keep_sync_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pin.img");
    let pool = Pool::create_image(&path, 320 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(9), true).unwrap();
    let inode = fs
        .create_node(1, "pin", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let data = vec![7; BLOCK];
    let writes = [(0, data.as_slice()), (BLOCK as u64, data.as_slice())];
    fs.write_batch(inode, &writes).unwrap().unwrap();
    let root = pool.raw_store().generation().unwrap();
    let prepared = fs.prepare_batch(inode, &writes).unwrap().unwrap();
    assert_eq!(pool.raw_store().activity().read_views, 1);
    assert!(pool.drain(std::time::Duration::from_millis(5)).is_err());
    assert_eq!(pool.raw_store().generation().unwrap(), root);
    drop(prepared);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    drop(fs);
    drop(pool);
    let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
    assert_eq!(
        read(&pool.filesystem(DatasetId(9), false).unwrap(), inode),
        vec![7; 2 * BLOCK]
    );
    drop(pool);
    let path = dir.path().join("one-view.img");
    let pool = Pool::create_image(
        &path,
        256 << 20,
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let fs = pool.filesystem(DatasetId(1), true).unwrap();
    let inode = fs
        .create_node(1, "fallback", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    assert!(fs.prepare_batch(inode, &writes).unwrap().is_none());
    assert_eq!(
        fs.write_batch(inode, &writes).unwrap(),
        Some(vec![BLOCK; 2])
    );
}
