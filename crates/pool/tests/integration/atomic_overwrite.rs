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

fn four_cut_blocks() -> Vec<Vec<u8>> {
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
            assert_eq!(count, 4);
            bytes
        })
        .collect()
}

#[test]
fn overwrite_overlay_and_prepared_write_groups_preserve_atomicity_checks_and_pinning() {
    let dir = tempfile::tempdir().unwrap();
    let limits = volume::Limits::default();

    // 1. Corrupt previous block rejects partial overwrite while full-block overwrite succeeds.
    {
        let image = dir.path().join("overwrite.img");
        let pool = Pool::create_image(&image, 32 << 20, limits.clone()).unwrap();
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
        let blob = pool.blob();
        let mut manifest = blob.manifest(&receipt.unwrap()).unwrap();
        let chunk = manifest.next_chunk().unwrap().unwrap();
        let locator = manifest.locator(chunk.handle).unwrap();
        drop((manifest, blob));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let offset = volume::format::physical(locator.address).unwrap()
            + u64::from(locator.stored_bytes)
            - 1;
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
        drop((fs, pool));
        let reopened = Pool::open(&[image], limits.clone()).unwrap();
        assert_eq!(
            read(&reopened.filesystem(DatasetId(7), false).unwrap(), inode),
            vec![9; BLOCK]
        );
    }

    // 2. Base overlay, partial patch, truncate, re-extension, write_pair, 4x4 novel batch,
    //    prepared_write_group checks/flush sharing, dedup refresh/rebase, and snapshot pinning.
    {
        let image = dir.path().join("groups.img");
        let pool = Pool::create_image(&image, 320 << 20, limits.clone()).unwrap();
        let store = pool.raw_store();
        let fs = pool.filesystem(DatasetId(7), true).unwrap();
        assert_eq!(fs.max_atomic_write_blocks(), Some(4));

        // Base overlay + partial patch + truncate + re-extension.
        let base_bytes: Vec<u8> = (0..3 * BLOCK + 17).map(|i| (i % 251) as u8).collect();
        let base_inode = fs
            .replace_object(
                1,
                "base",
                &mut Cursor::new(&base_bytes),
                EntryCondition::Missing,
                &[],
            )
            .unwrap()
            .0
            .inode;
        fs.write(base_inode, BLOCK as u64, &vec![9; BLOCK]).unwrap();
        fs.write(base_inode, (BLOCK + 1) as u64, b"partial")
            .unwrap();
        fs.setattr(
            base_inode,
            &SetAttributes {
                size: Some((BLOCK + 5) as u64),
                ..Default::default()
            },
        )
        .unwrap();
        fs.setattr(
            base_inode,
            &SetAttributes {
                size: Some(base_bytes.len() as u64),
                ..Default::default()
            },
        )
        .unwrap();
        let mut expected_base = base_bytes.clone();
        expected_base[BLOCK..2 * BLOCK].fill(9);
        expected_base[BLOCK + 1..BLOCK + 5].copy_from_slice(b"part");
        expected_base[BLOCK + 5..].fill(0);
        assert_eq!(read(&fs, base_inode), expected_base);

        // write_pair publishes 1 root with +2 change and sparse middle hole.
        let pair_inode = fs
            .create_node(1, "pair", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let pair_before = fs.getattr(pair_inode).unwrap();
        let root = store.generation().unwrap();
        assert_eq!(
            fs.write_pair(
                pair_inode,
                (2 * BLOCK) as u64,
                &vec![11; BLOCK],
                0,
                &vec![22; BLOCK]
            )
            .unwrap(),
            Some([BLOCK; 2])
        );
        assert_eq!(store.generation().unwrap(), root + 1);
        assert_eq!(
            fs.getattr(pair_inode).unwrap().change,
            pair_before.change + 2
        );

        // 4 novel 4-chunk blocks fit default write limits; prepare_batch refreshes dedup,
        // rebases after rename/truncate, enforces checked rejection, and pins snapshot against drain.
        let data = four_cut_blocks();
        let writes: Vec<_> = data
            .iter()
            .enumerate()
            .map(|(i, b)| ((i * BLOCK) as u64, b.as_slice()))
            .collect();
        let a = fs
            .create_node(1, "a", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let b = fs
            .create_node(1, "b", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        fs.write(a, 0, &vec![99; 6 * BLOCK]).unwrap();
        let gen0 = store.generation().unwrap();
        let prepared = fs.prepare_batch(a, &writes).unwrap().unwrap();
        assert_eq!(store.generation().unwrap(), gen0);
        assert_eq!(store.activity().read_views, 1);

        let raw_buf = fs
            .reserve_write_buffer(data.iter().map(Vec::capacity).sum::<usize>() + 4096)
            .unwrap()
            .unwrap();
        assert_eq!(fs.write_batch(b, &writes).unwrap(), Some(vec![BLOCK; 4]));
        drop(raw_buf);
        fs.rename(1, "a", 1, "renamed").unwrap();
        fs.setattr(
            a,
            &SetAttributes {
                size: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        let gen_after_mut = store.generation().unwrap();
        assert_eq!(fs.publish_prepared(prepared).unwrap(), vec![BLOCK; 4]);
        assert_eq!(store.generation().unwrap(), gen_after_mut + 1);
        assert_eq!(store.activity().read_views, 0);
        fs.setattr(
            a,
            &SetAttributes {
                size: Some((6 * BLOCK) as u64),
                ..Default::default()
            },
        )
        .unwrap();
        let mut expected_a: Vec<u8> = data.iter().flatten().copied().collect();
        expected_a.resize(6 * BLOCK, 0);
        assert_eq!(read(&fs, a), expected_a);
        assert_eq!(fs.lookup(1, "renamed").unwrap(), a);

        // prepare_write_group checks each inode and shares one durable flush cut (2 vs 4 flushes).
        let inodes = ["g1", "g2"].map(|name| {
            fs.create_node(1, name, Kind::File, &SetAttributes::default(), None)
                .unwrap()
        });
        let initial = [vec![1; BLOCK], vec![2; BLOCK]];
        let update = [vec![3; BLOCK], vec![4; BLOCK]];
        let group_writes = [
            (inodes[1], 0, update[1].as_slice()),
            (inodes[0], 0, update[0].as_slice()),
        ];
        let flushes_before = store.telemetry().commit.io.flush_calls;
        for (inode, bytes) in inodes.iter().zip(&initial) {
            fs.write(*inode, 0, bytes).unwrap();
        }
        let separate = store.telemetry().commit.io.flush_calls - flushes_before;
        let prep_group = fs.prepare_write_group(&group_writes).unwrap().unwrap();
        let gen_deny = store.generation().unwrap();
        let refused = fs.publish_prepared_group_checked(prep_group, |inode, _| {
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
        assert_eq!(store.generation().unwrap(), gen_deny);

        let prep_group = fs.prepare_write_group(&group_writes).unwrap().unwrap();
        let flushes_before = store.telemetry().commit.io.flush_calls;
        assert_eq!(fs.publish_prepared(prep_group).unwrap(), vec![BLOCK; 2]);
        let grouped = store.telemetry().commit.io.flush_calls - flushes_before;
        assert_eq!((separate, grouped), (4, 2));

        // Prepared snapshot pin blocks pool drain until dropped, then drain + GC succeed.
        let pinned = fs.prepare_batch(a, &writes[..2]).unwrap().unwrap();
        assert_eq!(store.activity().read_views, 1);
        assert!(pool.drain(std::time::Duration::from_millis(5)).is_err());
        drop(pinned);
        assert_eq!(store.activity().read_views, 0);

        drop(writes);
        drop(data);
        drop((fs, store));
        pool.drain(std::time::Duration::from_secs(1)).unwrap();
        pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
        drop(pool);
        let reopened = Pool::open(&[image], limits.clone()).unwrap();
        let fs = reopened.filesystem(DatasetId(7), false).unwrap();
        assert_eq!(read(&fs, base_inode), expected_base);
        assert_eq!(read(&fs, a), expected_a);
        assert_eq!(inodes.map(|i| read(&fs, i)), update);
    }

    // 3. Small read-view limit (max_read_views = 1) falls back cleanly to sync write_batch.
    let one_view = Pool::create_image(
        dir.path().join("one-view.img"),
        256 << 20,
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let fs = one_view.filesystem(DatasetId(1), true).unwrap();
    let inode = fs
        .create_node(1, "fallback", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let data = vec![7; BLOCK];
    let writes = [(0, data.as_slice()), (BLOCK as u64, data.as_slice())];
    assert!(fs.prepare_batch(inode, &writes).unwrap().is_none());
    assert_eq!(
        fs.write_batch(inode, &writes).unwrap(),
        Some(vec![BLOCK; 2])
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
        drop((fs, pool));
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
