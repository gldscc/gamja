use super::*;
use crate::tests::blob::TestBlob;
use ::model::{ChunkId, DatasetId, OperationDecision, OperationId};
use contracts::frames::{Bytes, FrameCredit, FrameSink, VerifiedBlobSource};
use metadata::MetadataStore;
use std::io::{Read, Write};

struct ExactPayload(&'static [u8]);

impl ApprovedPayload for ExactPayload {
    fn copy_range(
        &self,
        _: &kv::Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        output.write_all(&self.0[offset as usize..(offset + length) as usize])?;
        Ok(())
    }
}

struct NoRead;

impl BlobPort for NoRead {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        Some(self)
    }

    fn prepare(
        &self,
        _: DatasetId,
        _: OperationId,
        _: &mut dyn Read,
    ) -> ::model::Result<PreparedReceipt> {
        unreachable!("fixture installs metadata directly")
    }

    fn read_range(
        &self,
        _: &PreparedReceipt,
        _: u64,
        _: u64,
        _: &mut dyn Write,
    ) -> ::model::Result<()> {
        panic!("the foreign receipt must never reach the Blob reader")
    }

    fn apply_decision(&self, _: &OperationDecision) -> ::model::Result<()> {
        unreachable!("fixture never publishes a Blob decision")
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
        panic!("the foreign receipt must never reach the frame reader")
    }
}

impl FrameSink for NoRead {
    fn frame_bytes(&self) -> usize {
        BLOCK_BYTES
    }

    fn reserve_credit(&mut self) -> ::model::Result<FrameCredit> {
        panic!("the foreign receipt must never reserve frame credit")
    }

    fn push(&mut self, _: FrameCredit, _: Bytes) -> ::model::Result<()> {
        panic!("the foreign receipt must never emit a frame")
    }
}

fn create_file<B: BlobPort>(files: &FileSystem<MetadataStore, B>, name: &str) -> Attributes {
    let inode = files
        .create_node(
            files.root(),
            name,
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    files
        .setattr(
            inode,
            &SetAttributes {
                size: Some(2 * BLOCK_BYTES as u64),
                ..Default::default()
            },
        )
        .unwrap();
    files.getattr(inode).unwrap()
}

#[test]
fn approved_write_bounds_projection_staging_and_foreign_receipt_rejection() {
    // 1. ApprovedWrite::end rejects empty, oversized, and i64::MAX-overflowing extents.
    let base = ApprovedWrite {
        inode: 2,
        generation: 1,
        predecessor_change: 1,
        timestamp: Time {
            seconds: 1,
            nanos: 0,
        },
        offset: 0,
        bytes: 1,
    };
    assert!(matches!(
        ApprovedWrite { bytes: 0, ..base }.end(),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        ApprovedWrite {
            bytes: ApprovedWrite::MAX_BYTES as u32 + 1,
            ..base
        }
        .end(),
        Err(Error::Invalid)
    ));
    for (offset, bytes) in [
        (i64::MAX as u64, 1),
        (i64::MAX as u64 - 1, 2),
        (u64::MAX, 1),
    ] {
        let invalid = ApprovedWrite {
            offset,
            bytes,
            ..base
        };
        assert!(matches!(invalid.end(), Err(Error::Invalid)));
        assert!(matches!(
            ApprovedEdit::write(invalid, Arc::new(ExactPayload(&[0; 2]))),
            Err(Error::Invalid)
        ));
    }
    let boundary = ApprovedWrite {
        offset: i64::MAX as u64 - 4,
        bytes: 4,
        ..base
    };
    assert_eq!(boundary.end().unwrap(), i64::MAX as u64);
    assert!(ApprovedEdit::write(boundary, Arc::new(ExactPayload(&[0; 4]))).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.path().join("store"), 64 << 20).unwrap(),
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(TestBlob::create(dir.path().join("blob.img")));
    let files = FileSystem::initialize(
        kv::Database::raw(store.clone(), b"journal-projection").unwrap(),
        DatasetId(2),
        metadata.clone(),
        blob,
    )
    .unwrap();

    // 2. Projected range writes preserve holes and unshadowed bytes without leaking read views.
    let sparse_inode = files
        .create_node(
            files.root(),
            "sparse",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let sparse = files.getattr(sparse_inode).unwrap();
    let origin = BLOCK_BYTES as u64 - 3;
    let edit = |offset, bytes: &'static [u8], step| {
        ApprovedEdit::write(
            ApprovedWrite {
                inode: sparse.inode,
                generation: sparse.generation,
                predecessor_change: sparse.change + step,
                timestamp: Time {
                    seconds: step as i64,
                    nanos: 0,
                },
                offset,
                bytes: bytes.len() as u32,
            },
            Arc::new(ExactPayload(bytes)),
        )
        .unwrap()
    };
    let first_two: ApprovedBatch = Arc::new([
        edit(origin, &[1, 2, 3, 4, 5, 6], 0),
        edit(origin + 2, &[7, 8], 1),
    ]);
    let pending =
        ApprovedView::budgeted(vec![first_two.clone()], store.reserve_memory(256).unwrap());
    let last = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            pending,
            sparse.inode,
            origin + 8..origin + 9,
            Time {
                seconds: 3,
                nanos: 0,
            },
            |attrs| {
                assert_eq!(attrs.size, origin + 6);
                assert_eq!(attrs.change, sparse.change + 2);
                Ok(())
            },
        )
        .unwrap();
    let hole_files = FileSystem::open_database(
        kv::Database::raw(store.clone(), b"journal-projection").unwrap(),
        DatasetId(2),
        metadata.clone(),
        Arc::new(NoRead),
    )
    .unwrap()
    .with_native_reads(
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
        |_, _, _| unreachable!("the original file is a hole"),
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
    );
    let view = ApprovedView::budgeted(
        vec![
            first_two,
            Arc::new([ApprovedEdit::write(last, Arc::new(ExactPayload(&[9]))).unwrap()]),
        ],
        store.reserve_memory(256).unwrap(),
    );
    let mut output = [0u8; 10];
    let read = hole_files
        .read_approved_at(
            store.snapshot().unwrap(),
            view,
            sparse.inode,
            origin - 1,
            &mut output,
            |attrs| {
                assert_eq!(attrs.size, origin + 9);
                assert_eq!(attrs.change, sparse.change + 3);
                assert_eq!(attrs.mtime.seconds, 3);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(read, 10);
    assert_eq!(output, [0, 1, 2, 7, 8, 5, 6, 0, 0, 9]);
    assert_eq!(store.activity().read_views, 0);

    // 3. stage_approved_write rejects foreign receipts, fits checkpoint cost, and rolls back epoch overflow.
    let attrs = create_file(&files, "range");
    files.write(attrs.inode, 0, &[7; BLOCK_BYTES]).unwrap();
    let current = files.getattr(attrs.inode).unwrap();
    let epoch = files.live_epoch().unwrap();
    let stage_origin = BLOCK_BYTES as u64 - 4;
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let stage_edit = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            None,
            current.inode,
            stage_origin..stage_origin + payload.len() as u64,
            Time {
                seconds: 55,
                nanos: 0,
            },
            |seen| {
                assert_eq!(*seen, current);
                Ok(())
            },
        )
        .unwrap();
    let (max_ops, max_bytes) = files.approved_write_checkpoint_cost(stage_edit).unwrap();
    {
        let raw = store.begin_write().unwrap();
        let tx = files.adopt_journal_checkpoint(raw).unwrap();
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
    let before = raw.write_cost();
    let tx = files.adopt_journal_checkpoint(raw).unwrap();
    let mut next_op = 100u128;
    let mut saw_block_source = false;
    let mut saw_empty_source = false;
    files
        .stage_approved_write(&tx, stage_edit, |fragment, source| {
            let mut block = [0u8; BLOCK_BYTES];
            match source {
                Some(WriteSource::Block(receipt)) => {
                    saw_block_source = true;
                    let mut out = std::io::Cursor::new(&mut block[..]);
                    files
                        .blob
                        .read_range(&receipt, 0, BLOCK_BYTES as u64, &mut out)
                        .map_err(Error::Storage)?;
                }
                Some(WriteSource::Base { .. }) => panic!("unexpected base source"),
                None => saw_empty_source = true,
            }
            let slice = &payload[fragment.payload.clone()];
            block[fragment.within..fragment.within + slice.len()].copy_from_slice(slice);
            next_op += 1;
            files
                .blob
                .prepare(files.dataset, OperationId(next_op), &mut block.as_slice())
                .map_err(Error::Storage)
        })
        .unwrap();
    assert!(saw_block_source && saw_empty_source);
    let raw = tx.into_staged_native().unwrap();
    let after = raw.write_cost();
    assert!(after.operations - before.operations <= max_ops);
    assert!(after.bytes - before.bytes <= max_bytes);
    raw.commit().unwrap();
    assert_eq!(files.live_epoch().unwrap(), epoch + 1);
    let updated = files.getattr(attrs.inode).unwrap();
    assert_eq!(updated.change, current.change + 1);
    assert_eq!(updated.mtime.seconds, 55);
    let mut buf = [0u8; 12];
    assert_eq!(
        files.read(attrs.inode, stage_origin - 2, &mut buf).unwrap(),
        12
    );
    assert_eq!(buf, [7, 7, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0]);

    // 4. Foreign base receipt fails closed before any BlobPort reader is invoked.
    let foreign_attrs = create_file(&hole_files, "foreign-base");
    let mut node = hole_files.raw_node(foreign_attrs.inode).unwrap();
    node.base = Some(PreparedReceipt {
        dataset_id: DatasetId(hole_files.dataset.0 + 1),
        operation_id: OperationId(1),
        content_hash: ChunkId([1; 32]),
        logical_bytes: foreign_attrs.size,
    });
    node.base_visible = foreign_attrs.size;
    let tx = hole_files.database.begin_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        hole_files.pin_file(foreign_attrs.inode),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert!(matches!(
        hole_files.read_version_base_frames(
            crate::VersionBaseFramesRequest {
                inode: foreign_attrs.inode,
                generation: foreign_attrs.generation,
                change: foreign_attrs.change,
                size: foreign_attrs.size,
                offset: 0,
                length: foreign_attrs.size,
            },
            &mut NoRead,
        ),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    let mut out = [7; 8];
    assert!(matches!(
        hole_files.read(foreign_attrs.inode, 1, &mut out),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(out, [7; 8]);
    assert_eq!(
        hole_files
            .read(foreign_attrs.inode, foreign_attrs.size, &mut out)
            .unwrap(),
        0
    );
    let generation = store.generation().unwrap();
    assert!(matches!(
        hole_files.write(foreign_attrs.inode, 1, b"patch"),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.generation().unwrap(), generation);
    node.base_visible = 0;
    let tx = hole_files.database.begin_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        hole_files.read(foreign_attrs.inode, 1, &mut out).unwrap(),
        out.len()
    );
    assert_eq!(out, [0; 8]);

    // 5. Epoch overflow during stage_approved_write rolls back cleanly without mutating the store.
    let tx = files.database.begin_write().unwrap();
    tx.open_table(SYSTEM)
        .unwrap()
        .insert("live_epoch", u64::MAX)
        .unwrap();
    tx.commit().unwrap();
    let generation = store.generation().unwrap();
    let next_edit = ApprovedWrite {
        predecessor_change: updated.change,
        ..stage_edit
    };
    let raw = store.begin_write().unwrap();
    let tx = files.adopt_journal_checkpoint(raw).unwrap();
    let body = [9u8; BLOCK_BYTES];
    let receipt = files
        .blob
        .prepare(files.dataset, OperationId(999), &mut body.as_slice())
        .unwrap();
    assert!(matches!(
        files.stage_approved_write(&tx, next_edit, |_, _| Ok(receipt.clone())),
        Err(Error::Resource)
    ));
    drop(tx);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(files.live_epoch().unwrap(), u64::MAX);
    assert_eq!(files.getattr(attrs.inode).unwrap(), updated);
}
