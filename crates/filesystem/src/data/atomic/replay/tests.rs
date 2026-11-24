use super::*;
use crate::tests::blob::TestBlob;
use metadata::MetadataStore;

struct ExactPayload(&'static [u8]);

impl ApprovedPayload for ExactPayload {
    fn copy_range(
        &self,
        _: &kv::Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> ::model::Result<()> {
        output.write_all(&self.0[offset as usize..(offset + length) as usize])?;
        Ok(())
    }
}

type TestFiles = FileSystem<MetadataStore, TestBlob>;

fn native_files(path: &std::path::Path) -> (Arc<volume::Store>, TestFiles) {
    native_files_with_blob(path, Arc::new(TestBlob::create(path.join("blob.img"))))
}

fn native_files_with_blob<B: BlobPort>(
    path: &std::path::Path,
    blob: Arc<B>,
) -> (Arc<volume::Store>, FileSystem<MetadataStore, B>) {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(path.join("store"), 64 << 20).unwrap(),
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let files = FileSystem::initialize(
        kv::Database::raw(store.clone(), b"journal-projection").unwrap(),
        ::model::DatasetId(2),
        Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap())
                .unwrap(),
        ),
        blob,
    )
    .unwrap();
    (store, files)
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
fn approved_write_end_rejects_empty_oversized_and_above_i64_max() {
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
}

#[test]
fn projected_range_writes_preserve_holes_and_unshadowed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files(dir.path());
    let inode = files
        .create_node(
            files.root(),
            "sparse",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let file = files.getattr(inode).unwrap();
    let origin = BLOCK_BYTES as u64 - 3;
    let edit = |offset, bytes: &'static [u8], step| {
        ApprovedEdit::write(
            ApprovedWrite {
                inode: file.inode,
                generation: file.generation,
                predecessor_change: file.change + step,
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
    let timestamp = Time {
        seconds: 3,
        nanos: 0,
    };
    let last = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            pending,
            file.inode,
            origin + 8..origin + 9,
            timestamp,
            |attrs| {
                assert_eq!(attrs.size, origin + 6);
                assert_eq!(attrs.change, file.change + 2);
                Ok(())
            },
        )
        .unwrap();
    let files = files.with_native_reads(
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
    let read = files
        .read_approved_at(
            store.snapshot().unwrap(),
            view,
            file.inode,
            origin - 1,
            &mut output,
            |attrs| {
                assert_eq!(attrs.size, origin + 9);
                assert_eq!(attrs.change, file.change + 3);
                assert_eq!(attrs.mtime.seconds, 3);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(read, 10);
    assert_eq!(output, [0, 1, 2, 7, 8, 5, 6, 0, 0, 9]);
    assert_eq!(store.activity().read_views, 0);
}

#[test]
fn stage_approved_write_updates_fragments_within_cost_and_rolls_back_epoch_overflow() {
    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files(dir.path());
    let attrs = create_file(&files, "range");
    files.write(attrs.inode, 0, &[7; BLOCK_BYTES]).unwrap();
    let current = files.getattr(attrs.inode).unwrap();
    let epoch = files.live_epoch().unwrap();

    let origin = BLOCK_BYTES as u64 - 4;
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let edit = files
        .describe_approved_write(
            store.snapshot().unwrap(),
            None,
            current.inode,
            origin..origin + payload.len() as u64,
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
    let (max_ops, max_bytes) = files.approved_write_checkpoint_cost(edit).unwrap();

    // Foreign receipt returned from materialize must be rejected before commit.
    {
        let raw = store.begin_write().unwrap();
        let tx = files.adopt_journal_checkpoint(raw).unwrap();
        let foreign = PreparedReceipt {
            dataset_id: ::model::DatasetId(files.dataset.0 + 1),
            operation_id: ::model::OperationId(99),
            content_hash: ::model::ChunkId([1; 32]),
            logical_bytes: BLOCK_BYTES as u64,
        };
        assert!(matches!(
            files.stage_approved_write(&tx, edit, |_, _| Ok(foreign.clone())),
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
        .stage_approved_write(&tx, edit, |fragment, source| {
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
                .prepare(
                    files.dataset,
                    ::model::OperationId(next_op),
                    &mut block.as_slice(),
                )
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
    let mut read = [0u8; 12];
    assert_eq!(files.read(attrs.inode, origin - 2, &mut read).unwrap(), 12);
    assert_eq!(read, [7, 7, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0]);

    // Epoch overflow must fail cleanly and leave the store untouched.
    let tx = files.database.begin_write().unwrap();
    tx.open_table(SYSTEM)
        .unwrap()
        .insert("live_epoch", u64::MAX)
        .unwrap();
    tx.commit().unwrap();
    let generation = store.generation().unwrap();
    let next_edit = ApprovedWrite {
        predecessor_change: updated.change,
        ..edit
    };
    let raw = store.begin_write().unwrap();
    let tx = files.adopt_journal_checkpoint(raw).unwrap();
    let body = [9u8; BLOCK_BYTES];
    let receipt = files
        .blob
        .prepare(
            files.dataset,
            ::model::OperationId(999),
            &mut body.as_slice(),
        )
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

#[test]
fn file_body_rejects_a_foreign_base_receipt_before_reading() {
    use ::model::{ChunkId, DatasetId, OperationDecision, OperationId};
    use contracts::frames::{Bytes, FrameCredit, FrameSink, VerifiedBlobSource};
    use std::io::{Read, Write};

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

    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files_with_blob(dir.path(), Arc::new(NoRead));
    let files = files.with_native_reads(
        |_, _, _, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |_, _, _, _, _, _| unreachable!(),
    );
    let attrs = create_file(&files, "foreign-base");
    let mut node = files.raw_node(attrs.inode).unwrap();
    node.base = Some(PreparedReceipt {
        dataset_id: DatasetId(files.dataset.0 + 1),
        operation_id: OperationId(1),
        content_hash: ChunkId([1; 32]),
        logical_bytes: attrs.size,
    });
    node.base_visible = attrs.size;
    let tx = files.database.begin_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();

    assert!(matches!(
        files.pin_file(attrs.inode),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert!(matches!(
        files.read_version_base_frames(
            attrs.inode,
            attrs.generation,
            attrs.change,
            attrs.size,
            0,
            attrs.size,
            &mut NoRead
        ),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    let mut output = [7; 8];
    assert!(matches!(
        files.read(attrs.inode, 1, &mut output),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(output, [7; 8]);
    assert_eq!(files.read(attrs.inode, attrs.size, &mut output).unwrap(), 0);
    assert_eq!(output, [7; 8]);

    let generation = store.generation().unwrap();
    assert!(matches!(
        files.write(attrs.inode, 1, b"patch"),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.generation().unwrap(), generation);

    node.base_visible = 0;
    let tx = files.database.begin_write().unwrap();
    save_node(&tx, &node).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        files.read(attrs.inode, 1, &mut output).unwrap(),
        output.len()
    );
    assert_eq!(output, [0; 8]);
}
