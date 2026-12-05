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
