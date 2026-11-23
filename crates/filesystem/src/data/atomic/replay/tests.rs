use super::*;
use blob::BlobStore;
use metadata::MetadataStore;
use std::sync::{Mutex, RwLock};

struct Payload(u8);

impl ApprovedPayload for Payload {
    fn copy_range(
        &self,
        _: &kv::Snapshot,
        _: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> ::model::Result<()> {
        output.write_all(&vec![self.0; length as usize])?;
        Ok(())
    }
}

#[test]
fn exact_eof_edit_project_advances_only_the_expected_size() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, files) = native_files(dir.path());
    let old = create_file(&files, "target");
    let mut node = files.node(old.inode).unwrap();
    let edit = JournalBlockEdit {
        inode: old.inode,
        generation: old.generation,
        offset: old.size,
        predecessor_change: old.change,
        timestamp: Time {
            seconds: 42,
            nanos: 0,
        },
        kind: JournalEditKind::AppendAtEof,
    };
    let overwrite = JournalBlockEdit {
        kind: JournalEditKind::Overwrite,
        ..edit
    };
    assert!(matches!(overwrite.project(&mut node), Err(Error::Invalid)));
    let sparse = JournalBlockEdit {
        offset: old.size + BLOCK_BYTES as u64,
        ..edit
    };
    assert!(matches!(sparse.project(&mut node), Err(Error::Invalid)));
    assert_eq!(node.attrs, old);
    assert_eq!(
        edit.project(&mut node).unwrap(),
        old.size / BLOCK_BYTES as u64
    );
    assert_eq!(node.attrs.size, old.size + BLOCK_BYTES as u64);
    assert_eq!(node.attrs.change, old.change + 1);
    assert_eq!(node.data_change, node.attrs.change);
    assert_eq!(node.attrs.mtime, edit.timestamp);
    assert_eq!(node.attrs.ctime, edit.timestamp);
    assert!(matches!(edit.project(&mut node), Err(Error::Stale)));
}

#[test]
fn projected_range_writes_preserve_holes_and_unshadowed_bytes() {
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
    let first_two = Arc::new([
        edit(origin, &[1, 2, 3, 4, 5, 6], 0),
        edit(origin + 2, &[7, 8], 1),
    ]);
    let pending = ApprovedView::new([Some(first_two.clone()), None, None, None]);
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
    let journal = Journal {
        store,
        pending: ApprovedView::new([
            Some(first_two),
            Some(Arc::new([ApprovedEdit::write(
                last,
                Arc::new(ExactPayload(&[9])),
            )
            .unwrap()])),
            None,
            None,
        ])
        .unwrap(),
        gate: RwLock::new(()),
        prepared: Mutex::new(Vec::new()),
    };
    let files = files.with_journal(Arc::new(journal)).with_native_reads(
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
        |_, _, _| unreachable!("the original file is a hole"),
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
    );
    let (attrs, body) = files.pin_file(file.inode).unwrap();
    assert_eq!(attrs.size, origin + 9);
    assert_eq!(attrs.change, file.change + 3);
    assert_eq!(attrs.mtime.seconds, 3);
    let mut output = Vec::new();
    body.unwrap().copy(origin - 1, 10, &mut output).unwrap();
    assert_eq!(output, [0, 1, 2, 7, 8, 5, 6, 0, 0, 9]);
}

struct Journal {
    store: Arc<volume::Store>,
    pending: ApprovedView,
    gate: RwLock<()>,
    prepared: Mutex<Vec<JournalBlockEdit>>,
}

impl JournalAccess for Journal {
    fn capture(&self) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        Ok((self.store.snapshot()?, Some(self.pending.clone())))
    }

    fn admit_cow(&self) -> ::model::Result<RwLockReadGuard<'_, ()>> {
        Ok(self.gate.read().unwrap())
    }

    fn try_approve(
        &self,
        _: &[u8; BLOCK_BYTES],
        prepare: &mut dyn FnMut() -> Result<Option<JournalApproval>>,
    ) -> Result<bool> {
        let _guard = self.gate.write().unwrap();
        let Some(edit) = prepare()? else {
            return Ok(false);
        };
        self.prepared.lock().unwrap().push(edit.edit);
        Ok(true)
    }

    fn try_approve_group(
        &self,
        blocks: &[&[u8; BLOCK_BYTES]],
        prepare: &mut dyn FnMut() -> Result<Option<JournalGroupApproval>>,
    ) -> Result<bool> {
        let _guard = self.gate.write().unwrap();
        let Some(edits) = prepare()? else {
            return Ok(false);
        };
        self.prepared
            .lock()
            .unwrap()
            .extend(&edits.overwrites[..blocks.len()]);
        Ok(true)
    }
}

type TestFiles = FileSystem<MetadataStore, BlobStore>;

fn native_files(path: &std::path::Path) -> (Arc<volume::Store>, TestFiles) {
    native_files_with_blob(
        path,
        Arc::new(BlobStore::create(path.join("blob")).unwrap()),
    )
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
        Arc::new(MetadataStore::create(path.join("metadata"), 1 << 20).unwrap()),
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

#[test]
fn replay_materializes_one_receipt_for_two_edits_and_rolls_back_epoch_overflow() {
    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files(dir.path());
    let initial = create_file(&files, "file");
    let receipts = [7u8, 9].map(|byte| {
        let body = [byte; BLOCK_BYTES];
        files
            .blob
            .prepare(
                files.dataset,
                ::model::OperationId(u128::from(byte)),
                &mut body.as_slice(),
            )
            .unwrap()
    });
    let plan = |change, order: [usize; 2]| {
        std::array::from_fn::<_, 2, _>(|index| {
            let overwrite = JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: initial.inode,
                generation: initial.generation,
                offset: 0,
                predecessor_change: change + index as u64,
                timestamp: Time {
                    seconds: 42 + index as i64,
                    nanos: 0,
                },
            };
            (overwrite, receipts[order[index]].clone())
        })
    };
    let epoch = files.live_epoch().unwrap();
    let first = plan(initial.change, [0, 1]);
    assert!(!journal_edit_survives(&first, 0));
    assert!(journal_edit_survives(&first, 1));
    let mut invalid = first.clone();
    invalid[0].1.logical_bytes -= 1;
    assert!(matches!(
        files.replay_journal_edits(
            &invalid,
            &[],
            None,
            |_| Ok(vec![receipts[1].clone()]),
            |_| panic!("the shadowed approval still requires valid metadata"),
        ),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    let prepared = files.prepare_journal_replay(&first).unwrap();
    let stage = |plan: Option<&PreparedJournalReplay<'_>>| {
        let mut raw = store.begin_write().unwrap();
        raw.put(b"test/files-checkpoint-cut", b"atomic").unwrap();
        let before = raw.write_cost();
        let tx = files.adopt_journal_checkpoint(raw).unwrap();
        let reused = files
            .stage_journal_edits(&tx, &first, vec![receipts[1].clone()], &[], plan)
            .unwrap();
        (tx.into_staged_native().unwrap(), before, reused)
    };
    let (slow, before_slow, reused) = stage(None);
    assert!(!reused);
    let slow_operations = slow.write_cost().operations - before_slow.operations;
    drop(slow);
    let (fast, before_fast, reused) = stage(Some(&prepared));
    assert!(reused);
    assert!(fast.write_cost().operations - before_fast.operations < slow_operations);
    drop(fast);

    let tx = files
        .adopt_journal_checkpoint(store.begin_write().unwrap())
        .unwrap();
    tx.open_table(TRUNCATES)
        .unwrap()
        .insert(first[0].0.inode, 0)
        .unwrap();
    assert!(matches!(
        files.stage_journal_edits(&tx, &first, vec![receipts[1].clone()], &[], Some(&prepared)),
        Err(Error::Stale)
    ));
    drop(tx);

    store
        .transaction(|tx| tx.put(b"test/unrelated", b"generation changed"))
        .unwrap();
    let (stale, before_stale, reused) = stage(Some(&prepared));
    assert!(!reused);
    assert_eq!(
        stale.write_cost().operations - before_stale.operations,
        slow_operations
    );
    drop(stale);

    let prepared = files.prepare_journal_replay(&first).unwrap();
    let (raw, before_stage, reused) = stage(Some(&prepared));
    assert!(reused);
    let (operations, bytes) = files.journal_checkpoint_cost(&first, &[]).unwrap();
    assert_eq!(files.live_epoch().unwrap(), epoch);
    assert!(store.get(b"test/files-checkpoint-cut").unwrap().is_none());
    let after_stage = raw.write_cost();
    assert!(after_stage.operations - before_stage.operations <= operations);
    assert!(after_stage.bytes - before_stage.bytes <= bytes);
    raw.commit().unwrap();
    assert_eq!(
        store
            .get(b"test/files-checkpoint-cut")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"atomic"
    );
    let applied = files.getattr(initial.inode).unwrap();
    assert_eq!(applied.change, initial.change + 2);
    assert_eq!(applied.mtime, first[1].0.timestamp);
    assert_eq!(applied.ctime, first[1].0.timestamp);
    assert_eq!(files.live_epoch().unwrap(), epoch + 2);

    let tx = files.database.begin_write().unwrap();
    tx.open_table(SYSTEM)
        .unwrap()
        .insert("live_epoch", u64::MAX - 1)
        .unwrap();
    tx.commit().unwrap();
    let generation = store.generation().unwrap();
    let second = plan(applied.change, [1, 0]);
    assert!(matches!(
        files.replay_journal_edits(
            &second,
            &[],
            None,
            |_| Ok(vec![receipts[0].clone()]),
            |_| panic!("overflow must fail before committing the cut"),
        ),
        Err(Error::Resource)
    ));
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(files.live_epoch().unwrap(), u64::MAX - 1);
    assert_eq!(files.getattr(initial.inode).unwrap(), applied);
    let mut block = [0; BLOCK_BYTES];
    for (index, byte) in [9, 0].into_iter().enumerate() {
        assert_eq!(
            files
                .read(initial.inode, (index * BLOCK_BYTES) as u64, &mut block)
                .unwrap(),
            BLOCK_BYTES
        );
        assert_eq!(block, [byte; BLOCK_BYTES]);
    }
}

#[test]
fn checkpoint_preserves_interleaved_reused_approvals_and_checks_conflicting_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files(dir.path());
    let first = create_file(&files, "first");
    let second = create_file(&files, "second");
    for (inode, byte) in [(first.inode, 7), (second.inode, 9)] {
        files.write(inode, 0, &[byte; BLOCK_BYTES]).unwrap();
    }
    let inodes = [first.inode, second.inode].map(|inode| files.getattr(inode).unwrap());
    let originals = {
        let snapshot = files.database.begin_read().unwrap();
        let blocks = snapshot.open_table(BLOCKS).unwrap();
        inodes.each_ref().map(|attrs| {
            crate::data::read::block_receipt(&blocks, attrs.inode, 0)
                .unwrap()
                .unwrap()
        })
    };
    let writes = std::array::from_fn::<_, 4, _>(|index| {
        let inode = index % 2;
        let attrs = &inodes[inode];
        (
            JournalBlockEdit {
                inode: attrs.inode,
                generation: attrs.generation,
                offset: 0,
                predecessor_change: attrs.change + (index / 2) as u64,
                timestamp: Time {
                    seconds: 42 + index as i64,
                    nanos: 0,
                },
                kind: JournalEditKind::Overwrite,
            },
            originals[inode].clone(),
        )
    });
    let reuse = [true; 4];
    let epoch = files.live_epoch().unwrap();
    let mut conflicting = writes.clone();
    conflicting[0].1.content_hash = ::model::ChunkId([0xff; 32]);
    assert!(matches!(
        files.replay_journal_edits(
            &conflicting,
            &reuse,
            None,
            |_| Ok(originals.to_vec()),
            |_| panic!("a conflicting shadowed receipt cannot advance the cut")
        ),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(files.live_epoch().unwrap(), epoch);

    let raw = store.begin_write().unwrap();
    let before = raw.write_cost();
    let tx = files.adopt_journal_checkpoint(raw).unwrap();
    files
        .stage_journal_edits(&tx, &writes, originals.to_vec(), &reuse, None)
        .unwrap();
    let raw = tx.into_staged_native().unwrap();
    let after = raw.write_cost();
    let (operations, bytes) = files.journal_checkpoint_cost(&writes, &reuse).unwrap();
    let (operations_used, bytes_used) = (
        after.operations - before.operations,
        after.bytes - before.bytes,
    );
    assert!(operations_used <= operations && bytes_used <= bytes);
    eprintln!("files-replay-charge operations={operations_used} bytes={bytes_used}");
    raw.commit().unwrap();
    assert_eq!(files.live_epoch().unwrap(), epoch + 4);
    let mut body = [0; BLOCK_BYTES];
    for (index, byte) in [7, 9].into_iter().enumerate() {
        let attrs = files.getattr(inodes[index].inode).unwrap();
        assert_eq!(attrs.change, inodes[index].change + 2);
        assert_eq!(attrs.mtime, writes[index + 2].0.timestamp);
        assert_eq!(files.read(attrs.inode, 0, &mut body).unwrap(), BLOCK_BYTES);
        assert_eq!(body, [byte; BLOCK_BYTES]);
    }
}

#[test]
fn mixed_inode_approvals_project_in_order_and_read_the_latest_block() {
    let dir = tempfile::tempdir().unwrap();
    let (store, files) = native_files(dir.path());
    let first = create_file(&files, "first");
    let second = create_file(&files, "second");
    let edit = |attrs: &Attributes, block, step, fill| {
        ApprovedEdit::block(
            JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: attrs.inode,
                generation: attrs.generation,
                offset: block * BLOCK_BYTES as u64,
                predecessor_change: attrs.change + step,
                timestamp: Time {
                    seconds: i64::from(fill),
                    nanos: 0,
                },
            },
            Arc::new(Payload(fill)),
        )
    };
    let journal = Arc::new(Journal {
        store: store.clone(),
        pending: ApprovedView::new([
            Some(Arc::from([edit(&second, 0, 0, 9), edit(&first, 0, 0, 1)])),
            None,
            Some(Arc::from([edit(&second, 1, 1, 8), edit(&first, 0, 1, 2)])),
            None,
        ])
        .unwrap(),
        gate: RwLock::new(()),
        prepared: Mutex::new(Vec::new()),
    });
    let files = files.with_journal(journal.clone()).with_native_reads(
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
        |_, _, _| unreachable!("the original file is a hole"),
        |_, _, _, _, _, _| unreachable!("the original file is a hole"),
    );

    let current = files.getattr(first.inode).unwrap();
    assert_eq!(current.change, first.change + 2);
    assert_eq!(current.mtime.seconds, 2);
    for (attrs, expected) in [(&first, [2, 2, 0, 0]), (&second, [9, 9, 8, 8])] {
        let (selected, body) = files.pin_file(attrs.inode).unwrap();
        assert_eq!(selected.change, attrs.change + 2);
        let mut output = Vec::new();
        body.unwrap()
            .copy(BLOCK_BYTES as u64 - 2, 4, &mut output)
            .unwrap();
        assert_eq!(output, expected);
    }

    let bytes = [5; BLOCK_BYTES];
    assert!(matches!(
        files.write_journal_checked(first.inode, first.generation, first.change, 0, &bytes),
        Err(Error::Conflict)
    ));
    assert_eq!(
        files
            .write_journal_checked(first.inode, current.generation, current.change, 0, &bytes)
            .unwrap(),
        Some(BLOCK_BYTES)
    );
    assert_eq!(
        files
            .write_journal_group_checked(
                first.inode,
                &[(0, &bytes), (BLOCK_BYTES as u64, &bytes)],
                |attrs| {
                    assert_eq!(*attrs, current);
                    Ok(())
                }
            )
            .unwrap(),
        Some(vec![BLOCK_BYTES; 2])
    );
    let edits = journal.prepared.lock().unwrap();
    assert_eq!(edits.len(), 3);
    assert_eq!(edits[0].predecessor_change, current.change);
    assert_eq!(edits[1].predecessor_change, current.change);
    assert_eq!(edits[2].predecessor_change, current.change + 1);
    drop(edits);

    let targets = [
        (first.inode, 0, bytes.as_slice()),
        (second.inode, 0, bytes.as_slice()),
        (first.inode, BLOCK_BYTES as u64, bytes.as_slice()),
        (second.inode, BLOCK_BYTES as u64, bytes.as_slice()),
    ];
    assert_eq!(
        files
            .write_journal_group_across_inodes_checked(&[targets[0], targets[0]], |_| {
                panic!("duplicate blocks are rejected before admission")
            })
            .unwrap(),
        None
    );
    assert!(matches!(
        files.write_journal_group_across_inodes_checked(&targets, |attrs| {
            if attrs.inode == second.inode {
                return Err(Error::Permission);
            }
            Ok(())
        }),
        Err(PreparedGroupError::Rejected {
            inode,
            error: Error::Permission,
        }) if inode == second.inode
    ));
    assert!(matches!(
        files.write_journal_group_across_inodes_checked(
            &[targets[0], (u64::MAX, 0, bytes.as_slice())],
            |_| Ok(()),
        ),
        Err(PreparedGroupError::Rejected {
            inode: u64::MAX,
            error: Error::Stale,
        })
    ));
    assert_eq!(
        files
            .write_journal_group_across_inodes_checked(
                &[
                    targets[0],
                    (second.inode, 2 * BLOCK_BYTES as u64, bytes.as_slice())
                ],
                |_| Ok(()),
            )
            .unwrap(),
        None
    );
    assert_eq!(journal.prepared.lock().unwrap().len(), 3);

    let mut checked = Vec::new();
    assert_eq!(
        files
            .write_journal_group_across_inodes_checked(&targets, |attrs| {
                checked.push((attrs.inode, attrs.generation, attrs.change));
                Ok(())
            })
            .unwrap(),
        Some(vec![BLOCK_BYTES; 4])
    );
    assert_eq!(
        checked,
        [
            (first.inode, first.generation, first.change + 2),
            (second.inode, second.generation, second.change + 2),
        ]
    );
    let edits = journal.prepared.lock().unwrap();
    let applied: Vec<_> = edits[3..]
        .iter()
        .map(|edit| {
            (
                edit.inode,
                edit.generation,
                edit.offset,
                edit.predecessor_change,
            )
        })
        .collect();
    assert_eq!(
        applied,
        [
            (first.inode, first.generation, 0, first.change + 2),
            (second.inode, second.generation, 0, second.change + 2),
            (
                first.inode,
                first.generation,
                BLOCK_BYTES as u64,
                first.change + 3
            ),
            (
                second.inode,
                second.generation,
                BLOCK_BYTES as u64,
                second.change + 3
            ),
        ]
    );
    assert_eq!(store.activity().read_views, 0);
}
