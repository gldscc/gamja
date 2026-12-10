use super::*;
use crate::tests::blob::TestBlob;
use ::model::{ChunkId, DatasetId, OperationDecision, OperationId};
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime};
use contracts::frames::{Bytes, FrameCredit, FrameSink, VerifiedBlobSource};
use metadata::MetadataStore;
use std::io::{Read, Write};

struct ExactPayload(&'static [u8]);
impl ApprovedPayload for ExactPayload {
    fn copy_range(
        &self,
        _: &kv::Snapshot,
        off: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> ::model::Result<()> {
        out.write_all(&self.0[off as usize..(off + len) as usize])?;
        Ok(())
    }
}

struct NoRead;
impl BlobPort for NoRead {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        Some(self)
    }
    fn prepare_with_size(
        &self,
        _: DatasetId,
        _: OperationId,
        _: &mut dyn Read,
    ) -> ::model::Result<contracts::PreparedBlob> {
        unreachable!()
    }
    fn read_range(
        &self,
        _: &PreparedReceipt,
        _: u64,
        _: u64,
        _: &mut dyn Write,
    ) -> ::model::Result<()> {
        panic!("must not read")
    }
    fn apply_decision(&self, _: &OperationDecision) -> ::model::Result<()> {
        unreachable!()
    }
}
impl VerifiedBlobSource for NoRead {
    fn read_range_frames(
        &self,
        _: &PreparedReceipt,
        _: u64,
        _: u64,
        _: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        panic!("must not read frames")
    }
}
impl FrameSink for NoRead {
    fn frame_bytes(&self) -> usize {
        BLOCK_BYTES
    }
    fn reserve_credit(&mut self) -> ::model::Result<FrameCredit> {
        panic!("must not reserve")
    }
    fn push(&mut self, _: FrameCredit, _: Bytes) -> ::model::Result<()> {
        panic!("must not push")
    }
}

fn create_file<B: BlobPort>(files: &FileSystem<MetadataStore, B>, name: &str) -> FileAttributes {
    let i = files
        .create_node(
            files.root(),
            name,
            FileKind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    files
        .setattr(
            i,
            &FileSetAttributes {
                size: Some(2 * BLOCK_BYTES as u64),
                ..Default::default()
            },
        )
        .unwrap();
    files.getattr(i).unwrap()
}

#[test]
fn approved_write_bounds_projection_staging_and_foreign_receipt_rejection() {
    // 1. ApprovedWrite::end bounds & overflow checks.
    let ts = |seconds| FileTime { seconds, nanos: 0 };
    let base = ApprovedWrite {
        inode: 2,
        generation: 1,
        predecessor_change: 1,
        timestamp: ts(1),
        offset: 0,
        bytes: 1,
    };
    for (offset, bytes) in [
        (0, 0),
        (0, ApprovedWrite::MAX_BYTES as u32 + 1),
        (i64::MAX as u64, 1),
        (i64::MAX as u64 - 1, 2),
        (u64::MAX, 1),
    ] {
        let inv = ApprovedWrite {
            offset,
            bytes,
            ..base
        };
        assert!(matches!(inv.end(), Err(Error::Invalid)));
        if (1..=2).contains(&bytes) {
            assert!(matches!(
                ApprovedEdit::write(inv, Arc::new(ExactPayload(&[0; 2]))),
                Err(Error::Invalid)
            ));
        }
    }
    let ok = ApprovedWrite {
        offset: i64::MAX as u64 - 4,
        bytes: 4,
        ..base
    };
    assert_eq!(ok.end().unwrap(), i64::MAX as u64);
    assert!(ApprovedEdit::write(ok, Arc::new(ExactPayload(&[0; 4]))).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let grp = volume::device::Group::create_image(dir.path().join("store"), 64 << 20).unwrap();
    let lim = volume::Limits {
        max_read_views: 1,
        ..Default::default()
    };
    let store = Arc::new(volume::Store::new(grp, lim).unwrap());
    let meta = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(TestBlob::create(dir.path().join("blob.img")));
    let files = FileSystem::initialize(
        kv::Database::raw(store.clone(), b"journal-projection").unwrap(),
        DatasetId(2),
        meta.clone(),
        blob,
    )
    .unwrap();

    // 2. Projected range writes preserve holes and unshadowed bytes without leaking read views.
    let si = files
        .create_node(
            files.root(),
            "sparse",
            FileKind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    let sparse = files.getattr(si).unwrap();
    let origin = BLOCK_BYTES as u64 - 3;
    let edit = |offset, b: &'static [u8], step| {
        let w = ApprovedWrite {
            inode: sparse.inode,
            generation: sparse.generation,
            predecessor_change: sparse.change + step,
            timestamp: ts(step as i64),
            offset,
            bytes: b.len() as u32,
        };
        ApprovedEdit::write(w, Arc::new(ExactPayload(b))).unwrap()
    };
    let b1: ApprovedBatch = Arc::new([
        edit(origin, &[1, 2, 3, 4, 5, 6], 0),
        edit(origin + 2, &[7, 8], 1),
    ]);
    let v1 = ApprovedView::budgeted(vec![b1.clone()], store.reserve_memory(256).unwrap());
    let last = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            v1,
            sparse.inode,
            origin + 8..origin + 9,
            ts(3),
            |a| {
                assert_eq!((a.size, a.change), (origin + 6, sparse.change + 2));
                Ok(())
            },
        )
        .unwrap()
        .unwrap();
    let hole_files = FileSystem::open_database(
        kv::Database::raw(store.clone(), b"journal-projection").unwrap(),
        DatasetId(2),
        meta,
        Arc::new(NoRead),
    )
    .unwrap()
    .with_native_reads(
        |_, _, _, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |_, _, _, _, _, _| unreachable!(),
    );
    let b2: ApprovedBatch =
        Arc::new([ApprovedEdit::write(last, Arc::new(ExactPayload(&[9]))).unwrap()]);
    let view = ApprovedView::budgeted(vec![b1, b2], store.reserve_memory(256).unwrap());
    let mut out = [0u8; 10];
    let n = hole_files
        .read_approved_at(
            store.snapshot().unwrap(),
            view,
            sparse.inode,
            origin - 1,
            &mut out,
            |a| {
                assert_eq!(
                    (a.size, a.change, a.mtime.seconds),
                    (origin + 9, sparse.change + 3, 3)
                );
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        (n, out, store.activity().read_views),
        (10, [0, 1, 2, 7, 8, 5, 6, 0, 0, 9], 0)
    );

    // 3. stage_approved_write rejects foreign receipts, fits checkpoint cost, and updates state.
    let attrs = create_file(&files, "range");
    files.write(attrs.inode, 0, &[7; BLOCK_BYTES]).unwrap();
    let (cur, epoch) = (
        files.getattr(attrs.inode).unwrap(),
        files.live_epoch().unwrap(),
    );
    let (stage_off, payload) = (BLOCK_BYTES as u64 - 4, [1u8, 2, 3, 4, 5, 6, 7, 8]);
    let stage_edit = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            None,
            cur.inode,
            stage_off..stage_off + 8,
            ts(55),
            |s| {
                assert_eq!(*s, cur);
                Ok(())
            },
        )
        .unwrap()
        .unwrap();
    let (max_ops, max_bytes) = files.approved_write_checkpoint_cost(stage_edit).unwrap();
    {
        let tx = files
            .adopt_journal_checkpoint(store.begin_write().unwrap())
            .unwrap();
        let foreign = PreparedReceipt {
            dataset_id: DatasetId(files.dataset.0 + 1),
            operation_id: OperationId(99),
            content_hash: ChunkId([1; 32]),
            logical_bytes: BLOCK_BYTES as u64,
        };
        assert!(matches!(
            files.stage_approved_write(&tx, stage_edit, |_, _| Ok(foreign.clone())),
            Err(Error::Storage(::model::Error::Corruption(_)))
        ));
    }
    let raw = store.begin_write().unwrap();
    let c0 = raw.write_cost();
    let tx = files.adopt_journal_checkpoint(raw).unwrap();
    let (mut next_op, mut saw_blk, mut saw_empty) = (100u128, false, false);
    files
        .stage_approved_write(&tx, stage_edit, |frag, src| {
            let mut block = [0u8; BLOCK_BYTES];
            match src {
                Some(WriteSource::Block(r)) => {
                    saw_blk = true;
                    files
                        .blob
                        .read_range(
                            &r,
                            0,
                            BLOCK_BYTES as u64,
                            &mut std::io::Cursor::new(&mut block[..]),
                        )
                        .map_err(Error::Storage)?;
                }
                Some(WriteSource::Base { .. }) => panic!("unexpected base"),
                None => saw_empty = true,
            }
            let s = &payload[frag.payload.clone()];
            block[frag.within..frag.within + s.len()].copy_from_slice(s);
            next_op += 1;
            files
                .blob
                .prepare(files.dataset, OperationId(next_op), &mut block.as_slice())
                .map_err(Error::Storage)
        })
        .unwrap();
    assert!(saw_blk && saw_empty);
    let raw = tx.into_staged_native().unwrap();
    let c1 = raw.write_cost();
    assert!(c1.operations - c0.operations <= max_ops && c1.bytes - c0.bytes <= max_bytes);
    raw.commit().unwrap();
    let updated = files.getattr(attrs.inode).unwrap();
    assert_eq!(
        (
            files.live_epoch().unwrap(),
            updated.change,
            updated.mtime.seconds
        ),
        (epoch + 1, cur.change + 1, 55)
    );
    let mut buf = [0u8; 12];
    assert_eq!(
        (
            files.read(attrs.inode, stage_off - 2, &mut buf).unwrap(),
            buf
        ),
        (12, [7, 7, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0])
    );

    // 4. Foreign base receipt fails closed before BlobPort is invoked.
    let fa = create_file(&hole_files, "foreign-base");
    let mut node = hole_files.raw_node(fa.inode).unwrap();
    node.base = Some(PreparedReceipt {
        dataset_id: DatasetId(hole_files.dataset.0 + 1),
        operation_id: OperationId(1),
        content_hash: ChunkId([1; 32]),
        logical_bytes: fa.size,
    });
    node.base_visible = fa.size;
    let tx = hole_files.database.begin_native_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();
    let is_corrupt =
        |r: Result<()>| matches!(r, Err(Error::Storage(::model::Error::Corruption(_))));
    let vreq = crate::VersionBaseFramesRequest {
        inode: fa.inode,
        generation: fa.generation,
        change: fa.change,
        size: fa.size,
        offset: 0,
        length: fa.size,
    };
    assert!(is_corrupt(
        hole_files.pin_object("foreign-base").map(|_| ())
    ));
    assert!(is_corrupt(
        hole_files
            .read_version_base_frames(vreq, &mut NoRead)
            .map(|_| ())
    ));
    let mut out8 = [7; 8];
    assert!(is_corrupt(hole_files.read(fa.inode, 1, &mut out8).map(|_| ())) && out8 == [7; 8]);
    assert_eq!(hole_files.read(fa.inode, fa.size, &mut out8).unwrap(), 0);
    let g = store.generation().unwrap();
    assert!(
        is_corrupt(hole_files.write(fa.inode, 1, b"patch").map(|_| ()))
            && store.generation().unwrap() == g
    );
    node.base_visible = 0;
    let tx = hole_files.database.begin_native_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        (hole_files.read(fa.inode, 1, &mut out8).unwrap(), out8),
        (8, [0; 8])
    );

    // 5. Epoch overflow during stage_approved_write rolls back cleanly.
    let tx = files.database.begin_native_write().unwrap();
    tx.open_table(SYSTEM)
        .unwrap()
        .insert("live_epoch", u64::MAX)
        .unwrap();
    tx.commit().unwrap();
    let g = store.generation().unwrap();
    let tx = files
        .adopt_journal_checkpoint(store.begin_write().unwrap())
        .unwrap();
    let rec = files
        .blob
        .prepare(
            files.dataset,
            OperationId(999),
            &mut [9u8; BLOCK_BYTES].as_slice(),
        )
        .unwrap();
    let overflow = ApprovedWrite {
        predecessor_change: updated.change,
        ..stage_edit
    };
    assert!(matches!(
        files.stage_approved_write(&tx, overflow, |_, _| Ok(rec.clone())),
        Err(Error::Resource)
    ));
    drop(tx);
    assert_eq!(
        (
            store.generation().unwrap(),
            files.live_epoch().unwrap(),
            files.getattr(attrs.inode).unwrap()
        ),
        (g, u64::MAX, updated)
    );
}
