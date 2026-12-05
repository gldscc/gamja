use super::*;
use crate::blob::{StageKind, read};
use contracts::BlobPort;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, OperationDecision, OperationId, Result,
    UploadRequest,
};
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

fn commit_decision(receipt: &model::PreparedReceipt) -> OperationDecision {
    OperationDecision::Committed(CommittedObject {
        dataset_id: receipt.dataset_id,
        key: "obj".into(),
        generation: 1,
        receipt: receipt.clone(),
    })
}

fn abort_decision(dataset_id: DatasetId, operation_id: OperationId) -> OperationDecision {
    OperationDecision::Aborted(UploadRequest {
        dataset_id,
        operation_id,
        key: "obj".into(),
        expected_generation: 0,
    })
}

fn read_all(blob: &NativeBlob, receipt: &model::PreparedReceipt) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    blob.read_range(receipt, 0, receipt.logical_bytes, &mut out)?;
    Ok(out)
}

struct FailAfterBytes {
    data: Vec<u8>,
    fail_at: usize,
    pos: usize,
}

impl Read for FailAfterBytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::other("simulated mid-stream failure"));
        }
        let n = buf.len().min(self.fail_at - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn small_new_blob_prepares_in_one_cow_commit_and_commits_via_wal_with_crash_recovery() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("oneshot_small.img");
    let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let ds = DatasetId(7);
    let op = OperationId(11);

    let receipt = {
        let store = Arc::new(Store::new(
            Group::create_image(&path, 32 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;

        let gen_before = store.generation()?;
        let receipt = blob.prepare(ds, op, &mut &data[..])?;
        assert_eq!(store.generation()? - gen_before, 1);

        let snap = store.snapshot()?;
        let stage = read::stage(&snap, ds, op)?;
        assert_eq!(stage.kind, StageKind::Prepared);
        assert_eq!(stage.epoch, 2);
        drop(snap);

        // Retry of prepared operation hits terminal path with zero CoW commits.
        let gen_before_retry = store.generation()?;
        let retry = blob.prepare(ds, op, &mut &data[..])?;
        assert_eq!(retry, receipt);
        assert_eq!(store.generation()?, gen_before_retry);

        let gen_before_commit = store.generation()?;
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);
        assert!(store.overlay_pending_ops() > 0);

        // Idempotent repeat commit must also succeed with zero CoW commits.
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);

        receipt
    };

    // Reopen Store without explicit overlay flush to verify RPO=0 WAL replay of Committed stage.
    let store = Arc::new(Store::new(Group::open(&[path])?, Limits::default())?);
    let blob = NativeBlob::open(store.clone())?;
    let snap = store.snapshot()?;
    let recovered = read::stage(&snap, ds, op)?;
    assert_eq!(recovered.kind, StageKind::Committed);
    assert_eq!(recovered.epoch, 2);
    drop(snap);

    assert_eq!(read_all(&blob, &receipt)?, data);
    assert!(matches!(
        blob.apply_decision(&abort_decision(ds, op)),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn empty_zero_byte_blob_prepares_in_one_cow_commit_and_recovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("oneshot_empty.img");
    let ds = DatasetId(7);
    let op = OperationId(22);

    let receipt = {
        let store = Arc::new(Store::new(
            Group::create_image(&path, 32 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;

        let gen_before = store.generation()?;
        let receipt = blob.prepare(ds, op, &mut &[][..])?;
        assert_eq!(store.generation()? - gen_before, 1);
        assert_eq!(receipt.logical_bytes, 0);
        assert_eq!(receipt.content_hash, ChunkId::from_bytes(&[]));

        let gen_before_commit = store.generation()?;
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);
        receipt
    };

    let store = Arc::new(Store::new(Group::open(&[path])?, Limits::default())?);
    let blob = NativeBlob::open(store.clone())?;
    let snap = store.snapshot()?;
    assert_eq!(read::stage(&snap, ds, op)?.kind, StageKind::Committed);
    drop(snap);
    assert!(read_all(&blob, &receipt)?.is_empty());
    Ok(())
}

#[test]
fn large_multibatch_blob_falls_back_to_claim_and_streams_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("multibatch.img");
    let store = Arc::new(Store::new(
        Group::create_image(&path, 32 << 20)?,
        Limits::default(),
    )?);
    let blob = NativeBlob::initialize(store.clone())?;

    let data: Vec<u8> = (0..(2 * MAX_SMALL_BYTES + 137))
        .map(|i| (i % 251) as u8)
        .collect();
    let (mut batches, mut chunks, mut bytes) = (0usize, 0usize, 0usize);
    super::chunking::stream(&mut &data[..], |raw| {
        if chunks == 16 || bytes + raw.len() > MAX_SMALL_BYTES {
            batches += 1;
            chunks = 0;
            bytes = 0;
        }
        chunks += 1;
        bytes += raw.len();
        Ok(())
    })?;
    batches += usize::from(chunks != 0);
    assert!(batches > 1);

    let gen_before = store.generation()?;
    let receipt = blob.prepare(DatasetId(7), OperationId(33), &mut &data[..])?;
    assert_eq!(store.generation()? - gen_before, 1 + batches as u64);
    assert_eq!(read_all(&blob, &receipt)?, data);
    Ok(())
}

#[test]
fn existing_pending_stage_hits_resume_path_and_completes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("resume.img");
    let store = Arc::new(Store::new(
        Group::create_image(&path, 32 << 20)?,
        Limits::default(),
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let ds = DatasetId(7);
    let op = OperationId(44);

    let data: Vec<u8> = (0..(2 * MAX_SMALL_BYTES + 64))
        .map(|i| (i % 241) as u8)
        .collect();
    let mut partial = FailAfterBytes {
        data: data.clone(),
        fail_at: MAX_SMALL_BYTES + 512 * 1024,
        pos: 0,
    };
    assert!(blob.prepare(ds, op, &mut partial).is_err());

    let snap = store.snapshot()?;
    let pending = read::stage(&snap, ds, op)?;
    assert_eq!(pending.kind, StageKind::Pending);
    assert!(pending.logical > 0);
    drop(snap);

    assert!(matches!(
        blob.prepare(ds, op, &mut &b"wrong prefix"[..]),
        Err(Error::Conflict(_))
    ));
    let receipt = blob.prepare(ds, op, &mut &data[..])?;
    assert_eq!(read_all(&blob, &receipt)?, data);
    blob.apply_decision(&commit_decision(&receipt))?;
    assert_eq!(
        read::stage(&store.snapshot()?, ds, op)?.kind,
        StageKind::Committed
    );
    Ok(())
}

fn mixed_multichunk_payload(approx_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(approx_bytes);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    while out.len() < approx_bytes {
        // Alternate compressible runs with pseudo-random bytes so FastCDC cuts >= 4 varied chunks.
        let pattern = b"gamja-parallel-zstd-parity-segment-0123456789abcdef\n";
        for _ in 0..1024 {
            if out.len() >= approx_bytes {
                break;
            }
            let take = pattern.len().min(approx_bytes - out.len());
            out.extend_from_slice(&pattern[..take]);
        }
        for _ in 0..(48 * 1024) {
            if out.len() >= approx_bytes {
                break;
            }
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(state as u8);
        }
    }
    out
}

#[test]
fn multichunk_parallel_blake3_and_zstd_matches_sequential_encoding_byte_for_byte() -> Result<()> {
    let data = mixed_multichunk_payload(900 * 1024);
    assert!(data.len() <= MAX_SMALL_BYTES);

    let dir = tempfile::tempdir()?;
    let seq_store = Arc::new(Store::new(
        Group::create_image(dir.path().join("seq.img"), 32 << 20)?,
        Limits::default(),
    )?);
    NativeBlob::initialize(seq_store.clone())?;
    let ds = DatasetId(17);

    // Sequential per-chunk encoding baseline via Chunk::encode_input.
    let seq_snap = seq_store.snapshot()?;
    let mut seq_compressor = None;
    let mut seq_chunks = Vec::new();
    super::chunking::slice(&data, |raw| {
        seq_chunks.push(super::encoded::Chunk::encode_input(
            &seq_snap,
            ds,
            super::encoded::RawInput::Borrowed(raw),
            &mut seq_compressor,
            &seq_store,
        )?);
        Ok(())
    })?;
    drop(seq_compressor);
    drop(seq_snap);
    assert!(
        seq_chunks.len() >= 4 && seq_chunks.len() <= 16,
        "expected 4..=16 chunks for parallel oneshot parity test, got {}",
        seq_chunks.len()
    );

    // Parallel NativeBlob::prepare oneshot encoding on a fresh store.
    let par_store = Arc::new(Store::new(
        Group::create_image(dir.path().join("par.img"), 32 << 20)?,
        Limits::default(),
    )?);
    let par_blob = NativeBlob::initialize(par_store.clone())?;
    let receipt = par_blob.prepare(ds, OperationId(1), &mut &data[..])?;
    assert_eq!(receipt.logical_bytes, data.len() as u64);
    assert_eq!(receipt.content_hash, ChunkId::from_bytes(&data));
    assert_eq!(read_all(&par_blob, &receipt)?, data);

    let par_snap = par_store.snapshot()?;
    let mut cursor = par_blob.manifest(&receipt)?;
    let mut index = 0usize;
    while let Some(entry) = cursor.next_chunk()? {
        let seq = &seq_chunks[index];
        let loc = cursor.locator(entry.handle)?;
        assert_eq!(entry.logical_bytes, seq.logical);
        assert_eq!(loc.logical_bytes, seq.logical);
        assert_eq!(loc.hash, seq.hash);
        let seq_payload = seq.payload.as_ref().expect("fresh sequential payload");
        assert_eq!(loc.codec, seq_payload.codec());
        assert_eq!(loc.stored_bytes as usize, seq_payload.as_slice().len());
        let mut stored = vec![0u8; loc.stored_bytes as usize];
        par_snap.read_bytes(loc.address, &mut stored)?;
        assert_eq!(stored.as_slice(), seq_payload.as_slice());
        index += 1;
    }
    assert_eq!(index, seq_chunks.len());
    drop(cursor);
    drop(par_snap);

    // Second prepare on the same store must deduplicate all >=4 chunks cleanly.
    let unique_before = par_blob.stats()?.unique_chunks;
    let dedup_receipt = par_blob.prepare(ds, OperationId(2), &mut &data[..])?;
    assert_eq!(dedup_receipt.content_hash, receipt.content_hash);
    assert_eq!(dedup_receipt.logical_bytes, receipt.logical_bytes);
    assert_eq!(par_blob.stats()?.unique_chunks, unique_before);
    assert_eq!(read_all(&par_blob, &dedup_receipt)?, data);
    Ok(())
}
