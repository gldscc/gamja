use crate::support::create_image;
use contracts::files::{EntryCondition, FileKind, FileSetAttributes, WriteGroupError};

use model::*;
use pool::Pool;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

const BLOCK: usize = 65536;

fn read(fs: &pool::Files, inode: u64) -> Vec<u8> {
    let mut bytes = vec![0; fs.getattr(inode).unwrap().size as usize];
    assert_eq!(fs.read(inode, 0, &mut bytes).unwrap(), bytes.len());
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
                let start = cut * (model::cdc::MIN_BYTES + 14) + model::cdc::MIN_BYTES;
                bytes[start..start + CUT.len()].copy_from_slice(&CUT);
            }
            let mut count = 0;
            pool::blob::slice_bytes(&bytes, |c| {
                count += 1;
                assert!(unique.insert(ChunkId::from_bytes(c).0));
                Ok(())
            })
            .unwrap();
            assert!(count >= 1);
            bytes
        })
        .collect()
}

#[test]
fn overwrite_overlay_and_prepared_write_groups_preserve_atomicity_checks_and_pinning() {
    let dir = tempfile::tempdir().unwrap();
    let limits = volume::Limits::default();

    {
        let image = create_image(dir.path(), "overwrite.img", 32 << 20, limits.clone()).unwrap();
        let pool = Pool::open(std::slice::from_ref(&image), limits.clone()).unwrap();
        let fs = pool.filesystem(DatasetId(7), true).unwrap();
        let inode = fs
            .create_node(
                1,
                "file",
                FileKind::File,
                &FileSetAttributes::default(),
                None,
            )
            .unwrap();
        fs.write(inode, 0, &vec![7; BLOCK]).unwrap();
        let mut receipt = None;
        {
            let snap = pool
                .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .snapshot()
                .unwrap();
            pool::roots::visit_live_receipts(&snap, &mut |r| {
                if r.receipt.dataset_id == DatasetId(7) {
                    receipt = Some(r.receipt);
                }
                Ok(())
            })
            .unwrap();
        }
        let blob = pool.blob();
        let mut ptrs = Vec::new();
        blob.visit_receipt(&receipt.unwrap(), |ptr| {
            ptrs.push(ptr);
            Ok(())
        })
        .unwrap();
        drop(blob);

        let ptr = ptrs[0];
        let slot_offset = pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .block_container()
            .slab_region()
            .slot_physical_offset(ptr.slab_id.0, 0)
            .expect("slab slot present in BlockContainer Region 4");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let mut prefix_len_buf = [0u8; 4];
        file.seek(SeekFrom::Start(slot_offset)).unwrap();
        file.read_exact(&mut prefix_len_buf).unwrap();
        let seg_len = u64::from(u32::from_be_bytes(prefix_len_buf));
        file.seek(SeekFrom::Start(slot_offset + 4 + seg_len))
            .unwrap();
        file.read_exact(&mut prefix_len_buf).unwrap();
        let stripe_len = u64::from(u32::from_be_bytes(prefix_len_buf));
        let header_len = 8 + seg_len + stripe_len;
        let offset =
            slot_offset + header_len + u64::from(ptr.byte_offset) + u64::from(ptr.stored_len) - 1;
        let mut byte = [0];
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let before = pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .generation()
            .unwrap();
        assert!(
            fs.write(inode, 1, b"partial").is_err()
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .generation()
                    .unwrap()
                    == before
        );
        assert_eq!(fs.write(inode, 0, &vec![9; BLOCK]).unwrap(), BLOCK);
        drop((fs, pool));
        assert_eq!(
            read(
                &Pool::open(&[image], limits.clone())
                    .unwrap()
                    .filesystem(DatasetId(7), false)
                    .unwrap(),
                inode
            ),
            vec![9; BLOCK]
        );
    }

    {
        let image = create_image(dir.path(), "groups.img", 768 << 20, limits.clone()).unwrap();
        let pool = Pool::open(std::slice::from_ref(&image), limits.clone()).unwrap();
        let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        let fs = pool.filesystem(DatasetId(7), true).unwrap();
        assert_eq!(fs.max_atomic_write_blocks(), Some(4));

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
            &FileSetAttributes {
                size: Some((BLOCK + 5) as u64),
                ..Default::default()
            },
        )
        .unwrap();
        fs.setattr(
            base_inode,
            &FileSetAttributes {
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

        let pair_inode = fs
            .create_node(
                1,
                "pair",
                FileKind::File,
                &FileSetAttributes::default(),
                None,
            )
            .unwrap();
        store.flush_delta_overlay().unwrap();
        let (pair_before, root) = (fs.getattr(pair_inode).unwrap(), store.generation().unwrap());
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
        assert_eq!(
            (
                store.generation().unwrap(),
                fs.getattr(pair_inode).unwrap().change
            ),
            (root + 1, pair_before.change + 2)
        );

        let data = four_cut_blocks();
        let writes: Vec<_> = data
            .iter()
            .enumerate()
            .map(|(i, b)| ((i * BLOCK) as u64, b.as_slice()))
            .collect();
        let a = fs
            .create_node(1, "a", FileKind::File, &FileSetAttributes::default(), None)
            .unwrap();
        let b = fs
            .create_node(1, "b", FileKind::File, &FileSetAttributes::default(), None)
            .unwrap();
        fs.write(a, 0, &vec![99; 6 * BLOCK]).unwrap();
        let gen0 = store.generation().unwrap();
        let prepared = fs.prepare_batch(a, &writes).unwrap().unwrap();
        assert_eq!(
            (store.generation().unwrap(), store.activity().read_views),
            (gen0, 1)
        );

        let raw_buf = fs
            .reserve_write_buffer(data.iter().map(Vec::capacity).sum::<usize>() + 4096)
            .unwrap()
            .unwrap();
        assert_eq!(fs.write_batch(b, &writes).unwrap(), Some(vec![BLOCK; 4]));
        drop(raw_buf);
        fs.rename(1, "a", 1, "renamed").unwrap();
        fs.setattr(
            a,
            &FileSetAttributes {
                size: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        store.flush_delta_overlay().unwrap();
        let gen_after = store.generation().unwrap();
        assert_eq!(fs.publish_prepared(prepared).unwrap(), vec![BLOCK; 4]);
        assert_eq!(
            (store.generation().unwrap(), store.activity().read_views),
            (gen_after + 1, 0)
        );
        fs.setattr(
            a,
            &FileSetAttributes {
                size: Some((6 * BLOCK) as u64),
                ..Default::default()
            },
        )
        .unwrap();
        let mut expected_a: Vec<u8> = data.iter().flatten().copied().collect();
        expected_a.resize(6 * BLOCK, 0);
        assert_eq!(
            (read(&fs, a), fs.lookup(1, "renamed").unwrap()),
            (expected_a.clone(), a)
        );

        let inodes = ["g1", "g2"].map(|n| {
            fs.create_node(1, n, FileKind::File, &FileSetAttributes::default(), None)
                .unwrap()
        });
        let (initial, update) = (
            [vec![1; BLOCK], vec![2; BLOCK]],
            [vec![3; BLOCK], vec![4; BLOCK]],
        );
        let group_writes = [
            (inodes[1], 0, update[1].as_slice()),
            (inodes[0], 0, update[0].as_slice()),
        ];
        store.flush_delta_overlay().unwrap();
        let flushes_before = store.telemetry().commit.io.flush_calls;
        for (ino, bytes) in inodes.iter().zip(&initial) {
            fs.write(*ino, 0, bytes).unwrap();
        }
        let separate = store.telemetry().commit.io.flush_calls - flushes_before;
        let prep_group = fs.prepare_write_group(&group_writes).unwrap().unwrap();
        let gen_deny = store.generation().unwrap();
        let refused = fs.publish_prepared_group_checked(prep_group, |ino, _| {
            if ino == inodes[0] {
                Err(filesystem::model::Error::Permission)
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(refused, Err(WriteGroupError::Rejected { inode, error: filesystem::model::Error::Permission }) if inode == inodes[0])
        );
        assert_eq!(store.generation().unwrap(), gen_deny);

        let prep_group = fs.prepare_write_group(&group_writes).unwrap().unwrap();
        store.flush_delta_overlay().unwrap();
        let flushes_before = store.telemetry().commit.io.flush_calls;
        assert_eq!(fs.publish_prepared(prep_group).unwrap(), vec![BLOCK; 2]);
        assert_eq!(
            (
                separate,
                store.telemetry().commit.io.flush_calls - flushes_before
            ),
            (4, 2)
        );

        let pinned = fs.prepare_batch(a, &writes[..2]).unwrap().unwrap();
        assert_eq!(store.activity().read_views, 1);
        assert!(pool.drain(std::time::Duration::from_millis(5)).is_err());
        drop(pinned);
        drop(writes);
        drop((data, fs, store, pool));
        let reopened = Pool::open(&[image], limits.clone()).unwrap();
        assert!(crate::support::run_online_gc(&reopened).unwrap().ran);
        let fs = reopened.filesystem(DatasetId(7), false).unwrap();
        assert_eq!(
            (
                read(&fs, base_inode),
                read(&fs, a),
                inodes.map(|i| read(&fs, i))
            ),
            (expected_base, expected_a, update)
        );
    }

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
        .create_node(
            1,
            "fallback",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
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
        let inodes = ["first", "second"].map(|n| {
            let i = fs
                .create_node(1, n, FileKind::File, &FileSetAttributes::default(), None)
                .unwrap();
            fs.write(i, 0, &vec![7; 2 * BLOCK]).unwrap();
            i
        });
        let raw = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        let mut tx = raw.begin_write().unwrap();
        tx.inject_fault(None).unwrap();
        tx.abort().unwrap();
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
    fs.publish_prepared(fs.prepare_write_group(&writes).unwrap().unwrap())
        .unwrap();
    drop(fs);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    let events = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .maintenance(|s| Ok(s.group().io_events()))
        .unwrap()
        - 5;
    drop(pool);

    let new: Vec<u8> = (8..12).flat_map(|b| vec![b; BLOCK]).collect();
    let old = vec![7; 4 * BLOCK];
    for (event, action, witness) in [
        (events - 4, FaultAction::FailBefore, false),
        (events - 3, FaultAction::FailAfter, false),
        (events - 2, FaultAction::FailAfter, true),
        (events, FaultAction::FailAfter, true),
    ] {
        let path = dir.path().join(format!("fault-{event}.img"));
        let (pool, fs, reopened) = fixture(&path);
        assert_eq!(reopened, inodes);
        let before = inodes.map(|i| fs.getattr(i).unwrap());
        {
            let raw = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
            let mut tx = raw.begin_write().unwrap();
            tx.inject_fault(Some(FaultInjection { event, action }))
                .unwrap();
            tx.abort().unwrap();
        }
        let res = fs.publish_prepared(fs.prepare_write_group(&writes).unwrap().unwrap());
        assert!(
            res.is_err()
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .is_fenced()
        );
        if witness {
            assert!(matches!(
                res,
                Err(filesystem::model::Error::Storage(Error::OutcomeUnknown(_)))
            ));
        }
        drop((fs, pool));

        let fs = Pool::open(&[path], volume::Limits::default())
            .unwrap()
            .filesystem(DatasetId(7), false)
            .unwrap();
        let bytes: Vec<_> = inodes.into_iter().flat_map(|i| read(&fs, i)).collect();
        if !witness {
            assert_eq!(bytes, old);
        }
        assert!(bytes == old || bytes == new, "never expose only one block");
        for (i, prev) in inodes.into_iter().zip(before) {
            assert_eq!(
                fs.getattr(i).unwrap().change,
                prev.change + if bytes == new { 2 } else { 0 }
            );
        }
    }
}
