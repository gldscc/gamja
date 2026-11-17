use crate::{BlobStore, chunking, format, index::DiskIndex};
use contracts::BlobPort;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt,
    Result, UploadRequest,
};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    sync::{Arc, mpsc},
    thread,
};

fn store() -> (tempfile::TempDir, BlobStore) {
    let parent = tempfile::tempdir().unwrap();
    let store = BlobStore::create(parent.path().join("blob")).unwrap();
    (parent, store)
}
fn request(op: u128) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(7),
        operation_id: OperationId(op),
        key: "file".into(),
        expected_generation: 0,
    }
}
fn committed(receipt: &PreparedReceipt) -> OperationDecision {
    OperationDecision::Committed(CommittedObject {
        dataset_id: receipt.dataset_id,
        key: "file".into(),
        generation: 1,
        receipt: receipt.clone(),
    })
}
fn prepare(store: &BlobStore, op: u128, data: &[u8]) -> Result<PreparedReceipt> {
    store.prepare(DatasetId(7), OperationId(op), &mut &data[..])
}
fn read(store: &BlobStore, receipt: &PreparedReceipt) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    store.read_range(receipt, 0, receipt.logical_bytes, &mut out)?;
    Ok(out)
}

struct Pattern {
    position: usize,
    length: usize,
    step: usize,
}
impl Read for Pattern {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= chunking::MAX_BYTES);
        let length = buffer.len().min(self.step).min(self.length - self.position);
        for (i, b) in buffer[..length].iter_mut().enumerate() {
            *b = ((self.position + i) % 251) as u8;
        }
        self.position += length;
        Ok(length)
    }
}

#[test]
fn streaming_chunk_boundaries_do_not_depend_on_input_fragmentation() -> Result<()> {
    let (_parent, store) = store();
    let length = 3 * 1024 * 1024 + 17;
    let a = store.prepare(
        DatasetId(7),
        OperationId(1),
        &mut Pattern {
            position: 0,
            length,
            step: 137,
        },
    )?;
    let before = store.stats()?;
    let b = store.prepare(
        DatasetId(7),
        OperationId(2),
        &mut Pattern {
            position: 0,
            length,
            step: chunking::MAX_BYTES,
        },
    )?;
    let after = store.stats()?;
    assert_eq!(a.content_hash, b.content_hash);
    assert_eq!(before.unique_chunks, after.unique_chunks);
    assert_eq!(before.pack_bytes, after.pack_bytes);
    let offset = chunking::MAX_BYTES as u64 - 13;
    let mut bytes = Vec::new();
    store.read_range(&b, offset, 37, &mut bytes)?;
    assert_eq!(
        bytes,
        (offset..offset + 37)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn compressed_chunks_are_exactly_deduplicated_within_dataset_only() -> Result<()> {
    let (_parent, store) = store();
    let bytes = vec![42u8; 1024 * 1024];
    let a = prepare(&store, 1, &bytes)?;
    let first = store.stats()?;
    assert!(first.unique_chunks > 0);
    assert!(first.stored_chunk_bytes < first.logical_chunk_bytes / 10);
    prepare(&store, 2, &bytes)?;
    let second = store.stats()?;
    assert_eq!(first.unique_chunks, second.unique_chunks);
    assert_eq!(first.pack_bytes, second.pack_bytes);
    store.prepare(DatasetId(8), OperationId(1), &mut &bytes[..])?;
    assert_eq!(store.stats()?.unique_chunks, first.unique_chunks * 2);
    assert_eq!(read(&store, &a)?, bytes);
    Ok(())
}

#[test]
fn prepared_retry_and_irreversible_decisions_survive_reopen() -> Result<()> {
    let (parent, store) = store();
    let a = prepare(&store, 1, b"hello world")?;
    assert_eq!(prepare(&store, 1, b"hello world")?, a);
    assert!(matches!(
        prepare(&store, 1, b"wrong"),
        Err(Error::Conflict(_))
    ));
    store.apply_decision(&OperationDecision::Pending(request(1)))?;
    assert_eq!(read(&store, &a)?, b"hello world");
    store.apply_decision(&committed(&a))?;
    store.apply_decision(&committed(&a))?;
    assert!(matches!(
        store.apply_decision(&OperationDecision::Aborted(request(1))),
        Err(Error::Conflict(_))
    ));
    let b = prepare(&store, 2, b"discard")?;
    store.apply_decision(&OperationDecision::Aborted(request(2)))?;
    store.apply_decision(&OperationDecision::Aborted(request(2)))?;
    assert!(matches!(read(&store, &b), Err(Error::NotFound)));
    drop(store);
    let store = BlobStore::open(parent.path().join("blob"))?;
    assert_eq!(read(&store, &a)?, b"hello world");
    assert!(matches!(
        prepare(&store, 2, b"discard"),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.apply_decision(&committed(&b)),
        Err(Error::Conflict(_))
    ));
    let empty = prepare(&store, 3, b"")?;
    assert!(read(&store, &empty)?.is_empty());
    Ok(())
}

#[test]
fn indexed_range_read_skips_corruption_outside_requested_chunks() -> Result<()> {
    let (_parent, store) = store();
    let receipt = store.prepare(
        DatasetId(7),
        OperationId(1),
        &mut Pattern {
            position: 0,
            length: 2 * chunking::MAX_BYTES + 33,
            step: chunking::MAX_BYTES,
        },
    )?;
    let data = store.generation()?;
    let mut manifest =
        crate::manifest::Reader::open(&store.path(DatasetId(7), OperationId(1), "manifest"))?;
    let first = manifest.record(0)?;
    let last = manifest.record(manifest.records - 1)?;
    if first.hash == last.hash {
        return Err(Error::Corruption("test needs distinct edge chunks".into()));
    }
    let location = data.index.get(DatasetId(7), first.hash)?.unwrap();
    let mut file = OpenOptions::new().write(true).open(crate::pack::path(
        &data.packs,
        DatasetId(7),
        location.pack,
    ))?;
    file.seek(SeekFrom::Start(location.offset + 96))?;
    file.write_all(b"X")?;
    let mut output = Vec::new();
    store.read_range(&receipt, last.offset, 1, &mut output)?;
    assert_eq!(output[0], (last.offset % 251) as u8);
    assert!(matches!(
        store.read_range(&receipt, 0, 1, &mut io::sink()),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn malformed_manifests_and_ranges_are_rejected_before_large_allocations() -> Result<()> {
    let (_parent, store) = store();
    let receipt = prepare(&store, 1, b"data")?;
    assert!(matches!(
        store.read_range(&receipt, u64::MAX, 1, &mut io::sink()),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.read_range(&receipt, 5, 0, &mut io::sink()),
        Err(Error::InvalidArgument(_))
    ));
    let mut wrong = receipt.clone();
    wrong.content_hash = ChunkId([3; 32]);
    assert!(matches!(read(&store, &wrong), Err(Error::Corruption(_))));
    OpenOptions::new()
        .write(true)
        .open(store.path(DatasetId(7), OperationId(1), "manifest"))?
        .set_len(format::RECEIPT_BYTES as u64 + 1)?;
    assert!(matches!(read(&store, &receipt), Err(Error::Corruption(_))));
    Ok(())
}

struct Broken {
    first: bool,
}
impl Read for Broken {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.first {
            self.first = false;
            b[0] = 1;
            Ok(1)
        } else {
            Err(io::Error::other("injected stream failure"))
        }
    }
}
#[test]
fn interrupted_prepare_is_not_published_and_retry_restarts_stream() -> Result<()> {
    let (parent, store) = store();
    assert!(
        store
            .prepare(DatasetId(7), OperationId(1), &mut Broken { first: true })
            .is_err()
    );
    assert!(
        !store
            .path(DatasetId(7), OperationId(1), "manifest")
            .exists()
    );
    drop(store);
    let store = BlobStore::open(parent.path().join("blob"))?;
    let receipt = prepare(&store, 1, b"retry")?;
    assert_eq!(read(&store, &receipt)?, b"retry");
    Ok(())
}

#[test]
fn abort_does_not_delete_chunks_shared_with_other_prepared_operations() -> Result<()> {
    let (_parent, store) = store();
    let first = prepare(&store, 1, b"shared")?;
    let second = prepare(&store, 2, b"shared")?;
    store.apply_decision(&OperationDecision::Aborted(request(1)))?;
    assert_eq!(read(&store, &second)?, b"shared");
    assert!(matches!(read(&store, &first), Err(Error::NotFound)));
    let stats = store.collect_garbage(&mut std::iter::empty())?;
    assert_eq!(stats.after.unique_chunks, 1);
    assert_eq!(read(&store, &second)?, b"shared");
    Ok(())
}

#[test]
fn gc_preserves_live_and_prepared_roots_reclaims_unreachable_data_and_reopens() -> Result<()> {
    let (parent, store) = store();
    let live = prepare(&store, 1, b"live")?;
    store.apply_decision(&committed(&live))?;
    let dead = prepare(&store, 2, b"dead")?;
    store.apply_decision(&committed(&dead))?;
    let pending = prepare(&store, 3, b"pending")?;
    let aborted = prepare(&store, 4, b"aborted")?;
    store.apply_decision(&OperationDecision::Aborted(request(4)))?;
    let before = store.stats()?;
    let gc = store.collect_garbage(&mut std::iter::once(Ok(live.clone())))?;
    assert!(gc.after.unique_chunks < before.unique_chunks);
    assert_eq!(gc.after.unique_chunks, 2);
    assert_eq!(read(&store, &live)?, b"live");
    assert_eq!(read(&store, &pending)?, b"pending");
    assert!(read(&store, &dead).is_err());
    assert!(matches!(read(&store, &aborted), Err(Error::NotFound)));
    assert!(matches!(
        prepare(&store, 2, b"dead"),
        Err(Error::Conflict(_))
    ));
    store.apply_decision(&committed(&dead))?;
    drop(store);
    let store = BlobStore::open(parent.path().join("blob"))?;
    assert_eq!(read(&store, &live)?, b"live");
    assert_eq!(read(&store, &pending)?, b"pending");
    let new = prepare(&store, 5, b"after GC")?;
    assert_eq!(read(&store, &new)?, b"after GC");
    Ok(())
}

struct Blocking {
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    done: bool,
}
impl Read for Blocking {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        if !self.done {
            self.done = true;
            self.started.send(()).unwrap();
            self.release.recv().unwrap();
        }
        Ok(0)
    }
}
#[test]
fn slow_input_does_not_hold_global_exclusive_lock_and_gc_refuses_active_work() -> Result<()> {
    let (_parent, store) = store();
    let store = Arc::new(store);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker = store.clone();
    let handle = thread::spawn(move || {
        worker.prepare(
            DatasetId(7),
            OperationId(1),
            &mut Blocking {
                started: started_tx,
                release: release_rx,
                done: false,
            },
        )
    });
    started_rx.recv().unwrap();
    let other = prepare(&store, 2, b"unblocked")?;
    assert_eq!(read(&store, &other)?, b"unblocked");
    assert!(matches!(
        store.collect_garbage(&mut std::iter::empty()),
        Err(Error::ResourceExhausted(_))
    ));
    release_tx.send(()).unwrap();
    handle.join().unwrap()?;
    Ok(())
}

#[test]
fn owner_and_version_boundaries_are_enforced() -> Result<()> {
    let (parent, store) = store();
    let path = parent.path().join("blob");
    assert!(matches!(BlobStore::open(&path), Err(Error::Conflict(_))));
    assert!(BlobStore::create(&path).is_err());
    drop(store);
    fs::write(path.join("format"), b"gamja-blob\n1\nrecord-bytes=65536\n")?;
    assert!(matches!(BlobStore::open(&path), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn disk_index_rehashes_without_loading_all_keys_into_memory() -> Result<()> {
    let parent = tempfile::tempdir()?;
    let index = DiskIndex::new(parent.path().to_path_buf());
    for n in 0..180u64 {
        let mut bytes = [0; 32];
        bytes[1..9].copy_from_slice(&n.to_le_bytes());
        let hash = ChunkId(bytes);
        index.get_or_insert(DatasetId(7), hash, || {
            Ok(crate::index::Location {
                pack: OperationId(1),
                offset: n,
                stored: 1,
                logical: 1,
                codec: 0,
            })
        })?;
    }
    drop(index);
    let index = DiskIndex::new(parent.path().to_path_buf());
    for n in 0..180u64 {
        let mut bytes = [0; 32];
        bytes[1..9].copy_from_slice(&n.to_le_bytes());
        assert_eq!(index.get(DatasetId(7), ChunkId(bytes))?.unwrap().offset, n);
    }
    let mut count = 0;
    index.for_each(|_, _, _| {
        count += 1;
        Ok(())
    })?;
    assert_eq!(count, 180);
    Ok(())
}

#[test]
fn shared_pack_and_index_shards_do_not_create_one_file_per_chunk_or_dataset() -> Result<()> {
    let (_parent, store) = store();
    let mut found = 0u128;
    for number in 0..100_000u64 {
        let bytes = number.to_le_bytes();
        if ChunkId::from_bytes(&bytes).0[0] != 42 {
            continue;
        }
        store.prepare(
            DatasetId(found as u64),
            OperationId(found + 1),
            &mut &bytes[..],
        )?;
        found += 1;
        if found == 20 {
            break;
        }
    }
    assert_eq!(found, 20);
    let data = store.generation()?;
    assert_eq!(fs::read_dir(&data.packs)?.count(), 1);
    assert_eq!(
        fs::read_dir(data.root.join("index"))?
            .filter(|entry| entry
                .as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "idx"))
            .count(),
        1
    );
    assert_eq!(store.stats()?.unique_chunks, 20);
    Ok(())
}

#[test]
fn failed_gc_root_publication_requires_reopen_and_keeps_old_data() -> Result<()> {
    let (parent, store) = store();
    let receipt = prepare(&store, 1, b"retained")?;
    store.apply_decision(&committed(&receipt))?;
    fs::create_dir(store.root.join("active.record.tmp"))?;
    assert!(
        store
            .collect_garbage(&mut std::iter::once(Ok(receipt.clone())))
            .is_err()
    );
    assert!(matches!(
        prepare(&store, 2, b"must not write retired data"),
        Err(Error::OutcomeUnknown(_))
    ));
    fs::remove_dir(store.root.join("active.record.tmp"))?;
    drop(store);
    let store = BlobStore::open(parent.path().join("blob"))?;
    assert_eq!(read(&store, &receipt)?, b"retained");
    assert_eq!(fs::read_dir(store.root.join("data"))?.count(), 1);
    Ok(())
}

#[test]
fn gc_root_enumeration_error_does_not_publish_partial_live_set() -> Result<()> {
    let (_parent, store) = store();
    let first = prepare(&store, 1, b"first")?;
    let second = prepare(&store, 2, b"second")?;
    store.apply_decision(&committed(&first))?;
    store.apply_decision(&committed(&second))?;
    let mut roots = [
        Ok(first.clone()),
        Err(Error::Io(io::Error::other("injected metadata failure"))),
    ]
    .into_iter();
    assert!(store.collect_garbage(&mut roots).is_err());
    assert_eq!(read(&store, &first)?, b"first");
    assert_eq!(read(&store, &second)?, b"second");
    Ok(())
}

#[test]
fn unpublished_gc_generation_is_discarded_on_reopen() -> Result<()> {
    let (parent, store) = store();
    let receipt = prepare(&store, 1, b"old root")?;
    crate::recovery::Generation::create(&store.root, 1)?;
    drop(store);
    let store = BlobStore::open(parent.path().join("blob"))?;
    assert_eq!(read(&store, &receipt)?, b"old root");
    assert!(!store.root.join("data/0000000000000001").exists());
    Ok(())
}

#[test]
fn gc_reuses_dense_packs_and_rewrites_sparse_packs() -> Result<()> {
    let (_parent, store) = store();
    let first = prepare(&store, 1, b"dense")?;
    store.apply_decision(&committed(&first))?;
    let before = store.stats()?;
    let gc = store.collect_garbage(&mut std::iter::once(Ok(first)))?;
    assert_eq!(gc.reused_pack_bytes, before.pack_bytes);
    assert_eq!(gc.rewritten_chunk_bytes, 0);

    let mut values = Vec::new();
    for value in 0..100_000u64 {
        let bytes = value.to_le_bytes();
        if ChunkId::from_bytes(&bytes).0[0] == 42 {
            values.push(bytes);
            if values.len() == 2 {
                break;
            }
        }
    }
    let a = prepare(&store, 2, &values[0])?;
    let b = prepare(&store, 3, &values[1])?;
    store.apply_decision(&committed(&a))?;
    store.apply_decision(&committed(&b))?;
    let gc = store.collect_garbage(&mut std::iter::once(Ok(a.clone())))?;
    assert!(gc.reclaimed_pack_bytes > 0);
    assert_eq!(gc.after.unique_chunks, 1);
    assert_eq!(gc.rewritten_chunk_bytes, 8);
    assert_eq!(read(&store, &a)?, values[0]);
    assert!(read(&store, &b).is_err());
    store.apply_decision(&committed(&b))?;
    Ok(())
}

#[test]
fn compression_has_raw_fallback_and_bounded_decompression() -> Result<()> {
    let mut source = vec![0u8; chunking::MAX_BYTES];
    let mut state = 7u64;
    for byte in &mut source {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    let mut codec = crate::compression::Compressor::new()?;
    let (kind, encoded) = codec.encode(&source)?;
    assert_eq!(kind, crate::compression::RAW);
    assert_eq!(
        crate::compression::decode(kind, encoded, source.len())?,
        source
    );
    let repeated = vec![3u8; chunking::MAX_BYTES];
    let (kind, encoded) = codec.encode(&repeated)?;
    assert_eq!(kind, crate::compression::ZSTD);
    assert!(matches!(
        crate::compression::decode(kind, encoded, 1),
        Err(Error::Corruption(_))
    ));
    assert_eq!(
        crate::compression::decode(kind, encoded, repeated.len())?,
        repeated
    );
    Ok(())
}
