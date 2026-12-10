use crate::{FileSystem, directory::common::save_node, format::*, model::*};
use ::model::{ChunkId, ObjectMutation, validate_meta};
use contracts::files::{EntryCondition, FileAttributes, FileKind, FileTime};
use contracts::{BlobPort, NamespacePort};
use std::{
    io::Read,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) const MAX_ACTIVE_STAGES: usize = 64;

pub(super) enum StagedContent {
    Empty,
    SingleIntent {
        intent: [u8; 24],
        receipt: ::model::PreparedReceipt,
        stored_bytes: u64,
    },
    MultiBlock {
        inode: u64,
        hash: ChunkId,
        stored_bytes: u64,
    },
}

impl StagedContent {
    pub(super) fn stored_bytes(&self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::SingleIntent { stored_bytes, .. } | Self::MultiBlock { stored_bytes, .. } => {
                *stored_bytes
            }
        }
    }
}

pub(super) fn new_file_node(
    inode: u64,
    base: Option<::model::PreparedReceipt>,
    now: FileTime,
) -> Node {
    let size = base.as_ref().map_or(0, |receipt| receipt.logical_bytes);
    Node {
        data_change: 1,
        base,
        base_visible: size,
        attrs: FileAttributes {
            inode,
            generation: 1,
            kind: FileKind::File,
            size,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 0,
            change: 1,
            atime: now,
            mtime: now,
            ctime: now,
            exclusive_verifier: None,
        },
        parent: 1,
        target: String::new(),
    }
}

fn read_full_chunk(input: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    let mut length = 0;
    while length < buf.len() {
        match input.read(&mut buf[length..]) {
            Ok(0) => break,
            Ok(n) => length += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(length)
}

struct Permit<'a>(&'a AtomicUsize);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn is_stage(&self, inode: u64) -> Result<bool> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(STAGES).map_err(backend)?;
        Ok(table.get(inode).map_err(backend)?.is_some())
    }

    pub(super) fn allocate_stage_inode(&self, tx: &kv::WriteTransaction<'_>) -> Result<u64> {
        let mut system = tx.open_table(SYSTEM).map_err(backend)?;
        let next = system
            .get("next_inode")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing inode counter"))?
            .value()
            .checked_add(1)
            .ok_or(Error::Resource)?;
        if next > self.lifecycle.inode_limit.load(Ordering::Acquire) {
            return Err(Error::Resource);
        }
        system.insert("next_inode", next).map_err(backend)?;
        Ok(next)
    }

    fn begin_stage(&self) -> Result<u64> {
        let tx = self.begin_write()?;
        Self::admit_intent(&tx)?;
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .len()
            .map_err(backend)?
            >= 4096
        {
            return Err(Error::Resource);
        }
        let inode = self.allocate_stage_inode(&tx)?;
        let node = new_file_node(inode, None, FileTime::now());
        save_node(&tx, &node)?;
        tx.open_table(STAGES)
            .map_err(backend)?
            .insert(inode, &[1u8][..])
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        Ok(inode)
    }
    fn abandon_stage(&self, inode: u64) -> Result<()> {
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let tx = self.begin_write()?;
        let removed = tx
            .open_table(STAGES)
            .map_err(backend)?
            .remove(inode)
            .map_err(backend)?
            .is_some();
        tx.commit().map_err(uncertain)?;
        if removed {
            self.reclaim_unlinked_inner(inode, true)?;
        }
        Ok(())
    }
    pub(crate) fn recover_stages(&self) -> Result<()> {
        loop {
            let stages = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(STAGES).map_err(backend)?;
                let mut ids = Vec::new();
                for row in table.iter().map_err(backend)?.take(128) {
                    let (k, _) = row.map_err(backend)?;
                    ids.push(k.value());
                }
                ids
            };
            if stages.is_empty() {
                break;
            }
            for inode in stages {
                self.abandon_stage(inode)?;
            }
        }
        Ok(())
    }

    /// Publish `input` at `parent/name`, reporting whether it created or replaced the entry.
    /// Files protocol callers do not need the stored payload total.
    pub fn replace_object(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
    ) -> Result<(FileAttributes, ChunkId, ObjectMutation)> {
        self.replace_object_with_size(parent, name, input, condition, metadata)
            .map(|(attrs, hash, mutation, _)| (attrs, hash, mutation))
    }
    pub fn replace_object_with_size(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
    ) -> Result<(FileAttributes, ChunkId, ObjectMutation, u64)> {
        match self.replace_staged(parent, name, input, condition, metadata, (None, None))? {
            super::StageOutcome::New(attributes, hash, mutation, stored_bytes) => {
                Ok((attributes, hash, mutation, stored_bytes))
            }
            super::StageOutcome::Replay(_) | super::StageOutcome::Published { .. } => {
                Err(corrupt("unexpected ordinary publication replay"))
            }
        }
    }
    pub fn replace_object_properties(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        properties: &[contracts::FileProperty],
    ) -> Result<(FileAttributes, ChunkId)> {
        crate::properties::encode(properties)?;
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            metadata,
            (None, Some(properties)),
        )? {
            super::StageOutcome::New(a, h, _, _) => Ok((a, h)),
            _ => Err(corrupt("unexpected property publication replay")),
        }
    }
    pub fn replace_object_once(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        request: &::model::PublicationRequest,
    ) -> Result<::model::PutOutcome> {
        if let Some(object) = self.reserve_object_publication(request)? {
            return Ok(::model::PutOutcome::Replayed {
                info: object.replayed(),
            });
        }
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            &request.application_metadata,
            (Some(request), None),
        )? {
            super::StageOutcome::New(..) => Err(corrupt("publication ledger result missing")),
            super::StageOutcome::Replay(info) => Ok(::model::PutOutcome::Replayed { info }),
            super::StageOutcome::Published { info, stored_bytes } => {
                Ok(::model::PutOutcome::Committed { info, stored_bytes })
            }
        }
    }
    fn replace_staged(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        extra: (
            Option<&::model::PublicationRequest>,
            Option<&[contracts::FileProperty]>,
        ),
    ) -> Result<super::StageOutcome> {
        let (publication, properties) = extra;
        validate_meta(metadata)?;
        name_key(parent, name)?;
        self.require_approval_healthy()?;
        self.lifecycle
            .stages_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < MAX_ACTIVE_STAGES {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .map_err(|_| Error::Resource)?;
        let _permit = Permit(&self.lifecycle.stages_active);
        let staged = self.stage_stream_content(input)?;
        match self.publish_stage(
            &staged,
            (parent, name),
            condition,
            metadata,
            (publication, properties),
        ) {
            Ok(outcome) => {
                match &outcome {
                    super::StageOutcome::Replay(_) => {
                        if let Ok(_recovery) = self.locks.recovery.read() {
                            self.cleanup_staged(&staged);
                        }
                    }
                    super::StageOutcome::New(..) | super::StageOutcome::Published { .. } => {
                        if let StagedContent::SingleIntent { receipt, .. } = &staged {
                            let _ = self.finalize(receipt);
                        }
                    }
                }
                Ok(outcome)
            }
            Err(error @ Error::Storage(::model::Error::OutcomeUnknown(_))) => Err(error),
            Err(error) => {
                if let Ok(_recovery) = self.locks.recovery.read() {
                    self.cleanup_staged(&staged);
                }
                Err(error)
            }
        }
    }

    fn cleanup_staged(&self, staged: &StagedContent) {
        match staged {
            StagedContent::Empty => {}
            StagedContent::SingleIntent { intent, .. } => {
                let _ = self.abort_intent(intent);
            }
            StagedContent::MultiBlock { inode, .. } => {
                let _ = self.abandon_stage(*inode);
            }
        }
    }

    fn stage_stream_content(&self, input: &mut dyn Read) -> Result<StagedContent> {
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        if let Some(writer) = &self.adapters.atomic_writer {
            self.stage_via_atomic_writer(writer.as_ref(), input)
        } else {
            self.stage_via_blocks(input)
        }
    }

    fn stage_via_atomic_writer(
        &self,
        writer: &dyn crate::AtomicBlockWriter,
        input: &mut dyn Read,
    ) -> Result<StagedContent> {
        let (operation, intent) = self.prepare_stage_intent()?;
        let prepared = match writer.prepare_stream(self.dataset, operation, input) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.abort_intent(&intent);
                return Err(error);
            }
        };
        let receipt = prepared.receipt;
        if receipt.dataset_id != self.dataset || receipt.operation_id != operation {
            let _ = self.abort_intent(&intent);
            return Err(corrupt("Blob returned a mismatched base extent"));
        }
        Ok(StagedContent::SingleIntent {
            intent,
            receipt,
            stored_bytes: prepared.stored_bytes,
        })
    }

    fn prepare_stage_intent(&self) -> Result<(::model::OperationId, [u8; 24])> {
        let operation = self.allocator.allocate_operation(self.dataset)?;
        let intent = operation_key(self.dataset, operation);
        let tx = self.begin_write()?;
        Self::admit_intent(&tx)?;
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .len()
            .map_err(backend)?
            >= 4096
        {
            return Err(Error::Resource);
        }
        tx.open_table(PREPARING)
            .map_err(backend)?
            .insert(intent.as_slice(), block_key(0, u64::MAX).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        Ok((operation, intent))
    }

    fn stage_single_block(&self, bytes: &[u8]) -> Result<StagedContent> {
        let expected_hash = ChunkId::from_bytes(bytes);
        let (operation, intent) = self.prepare_stage_intent()?;
        let prepared = match self.blob.prepare_with_size(
            self.dataset,
            operation,
            &mut std::io::Cursor::new(bytes),
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.abort_intent(&intent);
                return Err(error.into());
            }
        };
        let receipt = prepared.receipt;
        if receipt.dataset_id != self.dataset
            || receipt.operation_id != operation
            || receipt.logical_bytes != bytes.len() as u64
            || receipt.content_hash != expected_hash
        {
            let _ = self.abort_intent(&intent);
            return Err(corrupt("Blob prepared a mismatched filesystem block"));
        }
        Ok(StagedContent::SingleIntent {
            intent,
            receipt,
            stored_bytes: prepared.stored_bytes,
        })
    }

    fn stage_via_blocks(&self, input: &mut dyn Read) -> Result<StagedContent> {
        let mut buffer = [0u8; BLOCK_BYTES];
        let first_len = read_full_chunk(input, &mut buffer)?;
        if first_len == 0 {
            return Ok(StagedContent::Empty);
        }
        let mut next_byte = [0u8; 1];
        let has_more = first_len == BLOCK_BYTES && read_full_chunk(input, &mut next_byte)? > 0;
        if !has_more {
            return self.stage_single_block(&buffer[..first_len]);
        }

        let inode = self.begin_stage()?;
        let mut hash = blake3::Hasher::new();
        let mut offset = 0u64;
        let mut stored_bytes = 0u64;
        let staged = (|| -> Result<()> {
            stored_bytes += self.write_stage_block(inode, offset, &buffer[..first_len])?;
            hash.update(&buffer[..first_len]);
            offset = first_len as u64;

            buffer[0] = next_byte[0];
            let rest = read_full_chunk(input, &mut buffer[1..])?;
            let second_len = 1 + rest;
            stored_bytes += self.write_stage_block(inode, offset, &buffer[..second_len])?;
            hash.update(&buffer[..second_len]);
            offset = offset
                .checked_add(second_len as u64)
                .ok_or(Error::Invalid)?;

            loop {
                let length = read_full_chunk(input, &mut buffer)?;
                if length == 0 {
                    break;
                }
                stored_bytes += self.write_stage_block(inode, offset, &buffer[..length])?;
                hash.update(&buffer[..length]);
                offset = offset.checked_add(length as u64).ok_or(Error::Invalid)?;
            }
            Ok(())
        })();
        if let Err(error) = staged {
            let _ = self.abandon_stage(inode);
            return Err(error);
        }
        Ok(StagedContent::MultiBlock {
            inode,
            hash: ChunkId(*hash.finalize().as_bytes()),
            stored_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::MAX_ACTIVE_STAGES;
    use crate::{
        AtomicBlockPlan, AtomicBlockWriter, BLOCK_BYTES, FileSystem,
        format::{BLOCKS, DECISIONS, PREPARING, STAGES},
        model::*,
        tests::blob::TestBlob,
    };
    use ::model::{
        ChunkId, DatasetId, ObjectCondition, ObjectMutation, OperationDecision, OperationId,
        PreparedReceipt, PublicationRequest,
    };
    use contracts::{
        BlobPort,
        files::{EntryCondition, FileKind},
    };
    use metadata::MetadataStore;
    use std::{
        io::{self, Cursor, Read, Write},
        sync::{
            Arc, Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    const DATASET: DatasetId = DatasetId(2);

    fn setup_with_store(
        path: &std::path::Path,
    ) -> (FileSystem<MetadataStore, TestBlob>, Arc<TestBlob>) {
        let grp = volume::device::Group::create_image(path.join("pool.img"), 64 << 20).unwrap();
        let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
        let meta = Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap())
                .unwrap(),
        );
        let blob = Arc::new(TestBlob::new(path));
        let fs = FileSystem::initialize(
            kv::Database::raw(store, b"filesystem").unwrap(),
            DATASET,
            meta,
            blob.clone(),
        )
        .unwrap();
        (fs, blob)
    }

    struct StreamAtomicBlob(TestBlob);

    struct NoopPlan;
    impl AtomicBlockPlan for NoopPlan {
        fn publish(&self, _: &kv::WriteTransaction<'_>) -> Result<Vec<PreparedReceipt>> {
            Ok(Vec::new())
        }
    }

    impl BlobPort for StreamAtomicBlob {
        fn prepare_with_size(
            &self,
            dataset: DatasetId,
            operation: OperationId,
            input: &mut dyn Read,
        ) -> ::model::Result<contracts::PreparedBlob> {
            self.0.prepare_with_size(dataset, operation, input)
        }

        fn read_range(
            &self,
            receipt: &PreparedReceipt,
            offset: u64,
            length: u64,
            out: &mut dyn Write,
        ) -> ::model::Result<()> {
            self.0.read_range(receipt, offset, length, out)
        }

        fn apply_decision(&self, decision: &OperationDecision) -> ::model::Result<()> {
            self.0.apply_decision(decision)
        }
    }

    impl AtomicBlockWriter for StreamAtomicBlob {
        fn encode(&self, _: DatasetId, _: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
            Ok(Box::new(NoopPlan))
        }

        fn prepare_stream(
            &self,
            dataset: DatasetId,
            operation: OperationId,
            input: &mut dyn Read,
        ) -> Result<contracts::PreparedBlob> {
            self.0
                .prepare_with_size(dataset, operation, input)
                .map_err(Error::Storage)
        }
    }

    struct GatedReader {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        payload: Vec<u8>,
        offset: usize,
        fail: bool,
        signaled: bool,
    }

    impl Read for GatedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.signaled {
                self.signaled = true;
                self.entered.wait();
                self.release.wait();
            }
            if self.fail {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "aborted stage"));
            }
            let remaining = &self.payload[self.offset..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.offset += n;
            Ok(n)
        }
    }

    fn read_all(fs: &FileSystem<MetadataStore, TestBlob>, inode: u64, size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size];
        let n = fs.read(inode, 0, &mut out).unwrap();
        out.truncate(n);
        out
    }

    fn assert_stage_tables_empty(fs: &FileSystem<MetadataStore, impl BlobPort>) {
        let tx = fs.database.begin_read().unwrap();
        assert_eq!(tx.open_table(STAGES).unwrap().len().unwrap(), 0);
        assert_eq!(tx.open_table(PREPARING).unwrap().len().unwrap(), 0);
        assert_eq!(tx.open_table(DECISIONS).unwrap().len().unwrap(), 0);
        assert_eq!(fs.lifecycle.stages_active.load(Ordering::Acquire), 0);
        assert!(!fs.has_active_references().unwrap());
    }

    #[test]
    fn sixteen_concurrent_replace_object_uploads_succeed_without_resource_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(crate::tests::setup(dir.path()));
        let bucket = fs
            .create_node(1, "bucket", FileKind::Directory, &Default::default(), None)
            .unwrap();

        const WORKERS: usize = 16;
        let start = Barrier::new(WORKERS);
        let resource_errors = AtomicUsize::new(0);

        thread::scope(|s| {
            for idx in 0..WORKERS {
                let fs = Arc::clone(&fs);
                let start = &start;
                let resource_errors = &resource_errors;
                s.spawn(move || {
                    let payload = format!("object-payload-{idx:02}-{}", "x".repeat(512 + idx * 37));
                    let meta = format!("meta-{idx:02}");
                    start.wait();
                    match fs.replace_object(
                        bucket,
                        &format!("key-{idx:02}"),
                        &mut Cursor::new(payload.as_bytes()),
                        EntryCondition::Missing,
                        meta.as_bytes(),
                    ) {
                        Ok((attrs, hash, mutation)) => {
                            assert_eq!(mutation, ObjectMutation::Created);
                            assert_eq!(attrs.size, payload.len() as u64);
                            assert_eq!(hash, ChunkId::from_bytes(payload.as_bytes()));
                        }
                        Err(Error::Resource) => {
                            resource_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => panic!("unexpected upload error for worker {idx}: {other:?}"),
                    }
                });
            }
        });

        assert_eq!(resource_errors.load(Ordering::Acquire), 0);
        assert_stage_tables_empty(&fs);

        for idx in 0..WORKERS {
            let payload = format!("object-payload-{idx:02}-{}", "x".repeat(512 + idx * 37));
            let meta = format!("meta-{idx:02}");
            let inode = fs.lookup(bucket, &format!("key-{idx:02}")).unwrap();
            let attrs = fs.getattr(inode).unwrap();
            assert_eq!(read_all(&fs, inode, payload.len() + 16), payload.as_bytes());
            let (stored_hash, stored_meta) = fs
                .metadata_for_version(inode, attrs.generation, attrs.change)
                .unwrap();
            assert_eq!(stored_hash, Some(ChunkId::from_bytes(payload.as_bytes())));
            assert_eq!(stored_meta, meta.as_bytes());
        }
    }

    #[test]
    fn active_stage_bound_enforces_max_active_stages_and_releases_on_publish_abort_and_conflict() {
        assert_eq!(MAX_ACTIVE_STAGES, 64);

        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(crate::tests::setup(dir.path()));
        let bucket = fs
            .create_node(1, "bounded", FileKind::Directory, &Default::default(), None)
            .unwrap();

        let entered = Arc::new(Barrier::new(MAX_ACTIVE_STAGES + 1));
        let release = Arc::new(Barrier::new(MAX_ACTIVE_STAGES + 1));

        thread::scope(|s| {
            let mut handles = Vec::with_capacity(MAX_ACTIVE_STAGES);
            for idx in 0..MAX_ACTIVE_STAGES {
                let fs = Arc::clone(&fs);
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                handles.push(s.spawn(move || {
                    let fail = idx % 2 == 1;
                    let mut reader = GatedReader {
                        entered,
                        release,
                        payload: format!("stage-{idx:02}").into_bytes(),
                        offset: 0,
                        fail,
                        signaled: false,
                    };
                    let res = fs.replace_object(
                        bucket,
                        &format!("item-{idx:02}"),
                        &mut reader,
                        EntryCondition::Missing,
                        b"",
                    );
                    (idx, fail, res)
                }));
            }

            // Wait until all MAX_ACTIVE_STAGES uploads hold active permits inside Read.
            entered.wait();
            assert_eq!(
                fs.lifecycle.stages_active.load(Ordering::Acquire),
                MAX_ACTIVE_STAGES
            );

            // The 65th concurrent stage must fail closed with Error::Resource.
            let rejected = fs.replace_object(
                bucket,
                "overflow",
                &mut Cursor::new(b"too-many"),
                EntryCondition::Missing,
                b"",
            );
            assert!(matches!(rejected, Err(Error::Resource)));

            // Release all 64 stages (half publish, half abort on Read error).
            release.wait();

            for handle in handles {
                let (idx, fail, res) = handle.join().unwrap();
                if fail {
                    assert!(res.is_err());
                } else {
                    let (attrs, hash, _) = res.unwrap();
                    let expected = format!("stage-{idx:02}");
                    assert_eq!(hash, ChunkId::from_bytes(expected.as_bytes()));
                    assert_eq!(
                        read_all(&fs, attrs.inode, expected.len() + 8),
                        expected.as_bytes()
                    );
                }
            }
        });

        assert_stage_tables_empty(&fs);

        // Aborted entries were never published, and conflict on existing name also releases cleanly.
        assert!(matches!(fs.lookup(bucket, "item-01"), Err(Error::NotFound)));
        assert!(matches!(
            fs.replace_object(
                bucket,
                "item-00",
                &mut Cursor::new(b"conflict"),
                EntryCondition::Missing,
                b"",
            ),
            Err(Error::Conflict)
        ));
        assert_stage_tables_empty(&fs);

        // Subsequent upload after release succeeds cleanly.
        let (attrs, _, _) = fs
            .replace_object(
                bucket,
                "after-release",
                &mut Cursor::new(b"recovered"),
                EntryCondition::Missing,
                b"",
            )
            .unwrap();
        assert_eq!(read_all(&fs, attrs.inode, 32), b"recovered");
        assert_stage_tables_empty(&fs);
    }

    #[test]
    fn single_chunk_staging_coalesces_metadata_writes_and_preserves_replay_and_multiblock() {
        let dir = tempfile::tempdir().unwrap();
        let (fs, _blob) = setup_with_store(dir.path());

        // 1. Empty (0-byte) upload commits cleanly without touching STAGES or BLOCKS.
        let (empty_attrs, empty_hash, empty_mutation) = fs
            .replace_object(
                1,
                "empty.bin",
                &mut Cursor::new(b""),
                EntryCondition::Missing,
                b"m0",
            )
            .unwrap();
        assert_eq!(empty_attrs.size, 0);
        assert_eq!(empty_mutation, ObjectMutation::Created);
        assert_eq!(empty_hash, ChunkId::from_bytes(b""));
        assert_eq!(read_all(&fs, empty_attrs.inode, 16), b"");
        {
            let rtx = fs.database.begin_read().unwrap();
            assert_eq!(rtx.open_table(BLOCKS).unwrap().len().unwrap(), 0);
        }
        assert_stage_tables_empty(&fs);

        // 2. Small single-chunk upload (<= BLOCK_BYTES) avoids STAGES/BLOCKS rows.
        let small = vec![0x5Au8; 1024];
        let (small_attrs, small_hash, _) = fs
            .replace_object(
                1,
                "small.bin",
                &mut Cursor::new(&small),
                EntryCondition::Missing,
                b"m1",
            )
            .unwrap();
        assert_eq!(small_hash, ChunkId::from_bytes(&small));
        assert_eq!(read_all(&fs, small_attrs.inode, small.len() + 16), small);

        // Exact BLOCK_BYTES boundary also stays on the single-chunk fast path.
        let exact_block = vec![0x3Cu8; BLOCK_BYTES];
        let (exact_attrs, exact_hash, _) = fs
            .replace_object(
                1,
                "exact.bin",
                &mut Cursor::new(&exact_block),
                EntryCondition::Missing,
                b"m2",
            )
            .unwrap();
        assert_eq!(exact_hash, ChunkId::from_bytes(&exact_block));
        assert_eq!(
            read_all(&fs, exact_attrs.inode, exact_block.len() + 16),
            exact_block
        );
        {
            let rtx = fs.database.begin_read().unwrap();
            assert_eq!(rtx.open_table(BLOCKS).unwrap().len().unwrap(), 0);
        }
        assert_stage_tables_empty(&fs);

        // 3. Multi-block upload (> BLOCK_BYTES) uses the staged block path cleanly.
        let multi: Vec<u8> = (0..(BLOCK_BYTES + 123)).map(|i| (i % 251) as u8).collect();
        let (multi_attrs, multi_hash, _) = fs
            .replace_object(
                1,
                "multi.bin",
                &mut Cursor::new(&multi),
                EntryCondition::Missing,
                b"m3",
            )
            .unwrap();
        assert_eq!(multi_hash, ChunkId::from_bytes(&multi));
        assert_eq!(read_all(&fs, multi_attrs.inode, multi.len() + 16), multi);
        assert_stage_tables_empty(&fs);
        // Replacing a live entry is reported by the publishing transaction as a replacement.
        let (_, _, replaced) = fs
            .replace_object(
                1,
                "multi.bin",
                &mut Cursor::new(b"replacement"),
                EntryCondition::Any,
                b"m3",
            )
            .unwrap();
        assert_eq!(replaced, ObjectMutation::Replaced);
        assert_stage_tables_empty(&fs);

        // 4. AtomicBlockWriter upload also preserves idempotent replace_object_once replay.
        let atomic_dir = tempfile::tempdir().unwrap();
        let grp =
            volume::device::Group::create_image(atomic_dir.path().join("atomic.img"), 64 << 20)
                .unwrap();
        let atomic_store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
        let meta = Arc::new(
            MetadataStore::initialize(
                kv::Database::raw(atomic_store.clone(), b"metadata").unwrap(),
            )
            .unwrap(),
        );
        let atomic_blob = Arc::new(StreamAtomicBlob(TestBlob::new(atomic_dir.path())));
        let atomic_fs = FileSystem::initialize(
            kv::Database::raw(atomic_store, b"filesystem").unwrap(),
            DATASET,
            meta,
            atomic_blob.clone(),
        )
        .unwrap()
        .with_atomic_writer(atomic_blob)
        .unwrap();

        let (a_attrs, a_hash, _) = atomic_fs
            .replace_object(
                1,
                "atomic.bin",
                &mut Cursor::new(b"atomic-single"),
                EntryCondition::Missing,
                b"am",
            )
            .unwrap();
        assert_eq!(a_hash, ChunkId::from_bytes(b"atomic-single"));
        let mut a_out = [0u8; 32];
        let n = atomic_fs.read(a_attrs.inode, 0, &mut a_out).unwrap();
        assert_eq!(&a_out[..n], b"atomic-single");
        assert_stage_tables_empty(&atomic_fs);

        // Idempotent replace_object_once replay (both reserved-before-commit and committed replay).
        let req = PublicationRequest {
            dataset_id: DATASET,
            request_id: ChunkId([9; 32]),
            signature: ChunkId([8; 32]),
            condition: ObjectCondition::Missing,
            key: "once.bin".into(),
            application_metadata: b"once-meta".into(),
        };
        let first = atomic_fs
            .replace_object_once(
                1,
                "once.bin",
                &mut Cursor::new(b"once-body"),
                EntryCondition::Missing,
                &req,
            )
            .unwrap();
        let replay = atomic_fs
            .replace_object_once(
                1,
                "once.bin",
                &mut Cursor::new(b"once-body"),
                EntryCondition::Missing,
                &req,
            )
            .unwrap();
        assert_eq!(first.info(), replay.info());
        assert!(matches!(first, ::model::PutOutcome::Committed { .. }));
        assert_eq!(first.info().mutation, Some(ObjectMutation::Created));
        assert!(matches!(replay, ::model::PutOutcome::Replayed { .. }));
        assert_eq!(replay.info().mutation, Some(ObjectMutation::Replayed));
        assert_eq!(
            atomic_fs
                .lookup_object_publication(&req)
                .unwrap()
                .unwrap()
                .mutation,
            None
        );
        assert_stage_tables_empty(&atomic_fs);

        // Also verify a replay hit inside publish_stage (pre-reserved ledger row) aborts staged intent cleanly.
        let req2 = PublicationRequest {
            dataset_id: DATASET,
            request_id: ChunkId([10; 32]),
            signature: ChunkId([11; 32]),
            condition: ObjectCondition::Missing,
            key: "race.bin".into(),
            application_metadata: b"race-meta".into(),
        };
        let race_gate = AtomicBool::new(false);
        struct RacingReader<'a> {
            fs: &'a FileSystem<MetadataStore, StreamAtomicBlob>,
            req: &'a PublicationRequest,
            done: &'a AtomicBool,
            body: &'a [u8],
            pos: usize,
        }
        impl Read for RacingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.done.swap(true, Ordering::AcqRel) {
                    // Concurrent winner publishes `req2` while this caller is still staging.
                    self.fs
                        .replace_object_once(
                            1,
                            "race.bin",
                            &mut Cursor::new(b"winner-body"),
                            EntryCondition::Missing,
                            self.req,
                        )
                        .unwrap();
                }
                let rem = &self.body[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        let mut racing = RacingReader {
            fs: &atomic_fs,
            req: &req2,
            done: &race_gate,
            body: b"loser-body",
            pos: 0,
        };
        let loser = atomic_fs
            .replace_object_once(1, "race.bin", &mut racing, EntryCondition::Missing, &req2)
            .unwrap();
        assert_eq!(loser.info().size, b"winner-body".len() as u64);
        // The loser hit the winner's ledger row inside the publishing transaction.
        assert!(matches!(loser, ::model::PutOutcome::Replayed { .. }));
        assert_eq!(loser.info().mutation, Some(ObjectMutation::Replayed));
        assert_stage_tables_empty(&atomic_fs);
    }
}
