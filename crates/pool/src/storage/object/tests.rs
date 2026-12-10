use crate::{
    Pool,
    blob::{StageKind, format::Stage, keys},
    storage::{ObjectCommitParams, check_condition},
};
use contracts::{
    BlobPort, MetadataPort, NamespacePort, NamespacePublication, ObjectPublication, ObjectService,
};
use model::{
    ChunkId, DatasetId, Error, MAX_META_BYTES, ObjectCondition, OperationDecision, OperationId,
    PublicationRequest, PutOutcome, Result,
};
use std::{
    cell::Cell,
    io::{self, Read},
};

fn test_pool() -> Result<(tempfile::TempDir, Pool)> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("publication-staging.img");
    let pool = Pool::create_image(&img, 16 << 20, volume::Limits::default())?;
    Ok((dir, pool))
}

fn pub_request(
    dataset_id: DatasetId,
    key: &str,
    tag: &[u8],
    condition: ObjectCondition,
) -> PublicationRequest {
    PublicationRequest {
        dataset_id,
        key: key.into(),
        request_id: ChunkId::from_bytes(tag),
        signature: ChunkId::from_bytes(b"streaming-pub-sig"),
        condition,
        application_metadata: b"streaming-meta".to_vec(),
    }
}

fn stage_kind(pool: &Pool, dataset: DatasetId, op: OperationId) -> Result<Option<StageKind>> {
    let snapshot = pool.store.snapshot()?;
    let Some(raw) = snapshot.get(&keys::stage(dataset, op))? else {
        return Ok(None);
    };
    Ok(Some(Stage::decode(&raw)?.kind))
}

fn manifest_entry_count(pool: &Pool, dataset: DatasetId, op: OperationId) -> Result<usize> {
    let snapshot = pool.store.snapshot()?;
    let prefix = keys::manifest_prefix(dataset, op);
    let mut rows = snapshot.export(Some(&prefix))?;
    let mut count = 0usize;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        count += 1;
    }
    Ok(count)
}

struct FailMidStream {
    data: Vec<u8>,
    fail_at: usize,
    pos: usize,
}

impl Read for FailMidStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::other("simulated mid-stream read error"));
        }
        let n = buf.len().min(self.fail_at - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn stale_streamed_publication_transitions_to_aborted_and_reclaims_staging() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(11);
    let req = pub_request(ds, "stream/stale", b"req-stale-1", ObjectCondition::Any);
    let body = vec![0x5a_u8; 64 * 1024];
    let reserved_op = Cell::new(None);

    let err = pool
        .objects
        .put_object_once_committing(
            &req,
            &mut body.as_slice(),
            |publication| {
                let upload = publication.reserve_publication(&req)?;
                reserved_op.set(Some(upload.operation_id));
                Ok(upload)
            },
            |publication, upload, receipt| {
                // Verify streaming prepare actually rooted a Prepared stage before commit.
                assert_eq!(
                    stage_kind(&pool, ds, upload.operation_id)?,
                    Some(StageKind::Prepared)
                );
                assert!(manifest_entry_count(&pool, ds, upload.operation_id)? > 0);
                // Simulate a competing writer advancing the key while prepare streamed.
                pool.objects.put_object(
                    ds,
                    &req.key,
                    &mut &b"competing-winner"[..],
                    ObjectCondition::Any,
                    b"winner-meta",
                )?;
                publication.commit_publication(&req, upload, receipt)
            },
        )
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));

    let op = reserved_op.get().expect("reservation should have run");
    assert!(matches!(
        pool.metadata.decision(ds, op)?,
        OperationDecision::Aborted(ref aborted) if aborted.operation_id == op
    ));
    // Prepared staging must be transitioned to Aborted and its manifest blocks reclaimed.
    assert_eq!(stage_kind(&pool, ds, op)?, Some(StageKind::Aborted));
    assert_eq!(manifest_entry_count(&pool, ds, op)?, 0);
    assert!(
        pool.metadata
            .decision_outbox()
            .scan_outbox(None, 16)?
            .is_empty()
    );

    // Even if the competing object is later deleted, the definitively rejected publication
    // must remain aborted and never resurrect.
    pool.objects
        .delete_object(ds, &req.key, ObjectCondition::Any)?;
    let retry_err = pool
        .objects
        .put_object_once(&req, &mut body.as_slice())
        .unwrap_err();
    assert!(matches!(retry_err, Error::Conflict(_)));
    Ok(())
}

#[test]
fn lost_commit_reply_after_definitive_rejection_resolves_abort_and_reclaims() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(12);
    let req = pub_request(
        ds,
        "stream/lost-abort-reply",
        b"req-lost-abort",
        ObjectCondition::Missing,
    );
    let body = vec![0x33_u8; 32 * 1024];
    let reserved_op = Cell::new(None);

    let err = pool
        .objects
        .put_object_once_committing(
            &req,
            &mut body.as_slice(),
            |publication| {
                let upload = publication.reserve_publication(&req)?;
                reserved_op.set(Some(upload.operation_id));
                Ok(upload)
            },
            |publication, upload, receipt| {
                pool.objects.put_object(
                    ds,
                    &req.key,
                    &mut &b"concurrent-create"[..],
                    ObjectCondition::Missing,
                    b"meta",
                )?;
                let rejection = publication
                    .commit_publication(&req, upload, receipt)
                    .unwrap_err();
                assert!(matches!(rejection, Error::Conflict(_)));
                // Simulate transport losing the rejection reply after metadata persisted ABORTED.
                Err(Error::OutcomeUnknown("commit reply lost".into()))
            },
        )
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));

    let op = reserved_op.get().expect("reservation should have run");
    assert!(matches!(
        pool.metadata.decision(ds, op)?,
        OperationDecision::Aborted(ref aborted) if aborted.operation_id == op
    ));
    assert_eq!(stage_kind(&pool, ds, op)?, Some(StageKind::Aborted));
    assert_eq!(manifest_entry_count(&pool, ds, op)?, 0);
    assert!(
        pool.metadata
            .decision_outbox()
            .scan_outbox(None, 16)?
            .is_empty()
    );
    Ok(())
}

#[test]
fn deferred_reclamation_after_definitive_rejection_recovers_via_outbox() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(13);
    let req = pub_request(
        ds,
        "stream/crash-before-notify",
        b"req-crash-notify",
        ObjectCondition::Missing,
    );
    let body = vec![0x7c_u8; 32 * 1024];

    let upload = pool.metadata.reserve_publication(&req)?;
    pool.metadata.begin_upload(&upload)?;
    let prepared = pool
        .blob
        .prepare_with_size(ds, upload.operation_id, &mut body.as_slice())?;
    pool.objects.put_object(
        ds,
        &req.key,
        &mut &b"competing"[..],
        ObjectCondition::Missing,
        b"meta",
    )?;
    // Metadata persists ABORTED + outbox entry; simulate process crash before Storage::notify.
    let err = pool
        .metadata
        .commit_publication(&req, &upload, &prepared.receipt)
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));
    assert_eq!(
        stage_kind(&pool, ds, upload.operation_id)?,
        Some(StageKind::Prepared)
    );
    assert!(manifest_entry_count(&pool, ds, upload.operation_id)? > 0);
    assert_eq!(
        pool.metadata.decision_outbox().scan_outbox(None, 16)?,
        vec![OperationDecision::Aborted(upload.clone())]
    );

    let batch = pool.objects.reconcile_outbox(16)?;
    assert_eq!(batch.applied, 1);
    assert_eq!(
        stage_kind(&pool, ds, upload.operation_id)?,
        Some(StageKind::Aborted)
    );
    assert_eq!(manifest_entry_count(&pool, ds, upload.operation_id)?, 0);
    assert!(
        pool.metadata
            .decision_outbox()
            .scan_outbox(None, 16)?
            .is_empty()
    );
    Ok(())
}

#[test]
fn uncertain_or_transient_publication_failure_remains_pending_and_resumable() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(14);
    let body = vec![0x9e_u8; 48 * 1024];

    // 1. Uncertain OutcomeUnknown before metadata commit leaves Pending + Prepared intact.
    let req_unknown = pub_request(
        ds,
        "stream/uncertain",
        b"req-uncertain",
        ObjectCondition::Missing,
    );
    let reserved_unknown = Cell::new(None);
    let err = pool
        .objects
        .put_object_once_committing(
            &req_unknown,
            &mut body.as_slice(),
            |publication| {
                let upload = publication.reserve_publication(&req_unknown)?;
                reserved_unknown.set(Some(upload.operation_id));
                Ok(upload)
            },
            |_publication, _upload, _receipt| Err(Error::OutcomeUnknown("commit timeout".into())),
        )
        .unwrap_err();
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    let op_unknown = reserved_unknown.get().expect("reservation should have run");
    assert!(matches!(
        pool.metadata.decision(ds, op_unknown)?,
        OperationDecision::Pending(ref pending) if pending.operation_id == op_unknown
    ));
    assert_eq!(
        stage_kind(&pool, ds, op_unknown)?,
        Some(StageKind::Prepared)
    );
    assert!(manifest_entry_count(&pool, ds, op_unknown)? > 0);

    // Retry with the same PublicationRequest must resume and commit cleanly.
    let committed = pool
        .objects
        .put_object_once(&req_unknown, &mut body.as_slice())?;
    assert!(matches!(committed, PutOutcome::Committed { .. }));
    let mut fetched = Vec::new();
    pool.objects
        .get_range(committed.info(), 0, committed.info().size, &mut fetched)?;
    assert_eq!(fetched, body);

    // 2. Transient mid-stream Io error leaves Pending and succeeds on full retry.
    let req_io = pub_request(
        ds,
        "stream/io-retry",
        b"req-io-retry",
        ObjectCondition::Missing,
    );
    let mut failing = FailMidStream {
        data: body.clone(),
        fail_at: 8 * 1024,
        pos: 0,
    };
    let io_err = pool
        .objects
        .put_object_once(&req_io, &mut failing)
        .unwrap_err();
    assert!(matches!(io_err, Error::Io(_)));

    let committed_io = pool
        .objects
        .put_object_once(&req_io, &mut body.as_slice())?;
    assert!(matches!(committed_io, PutOutcome::Committed { .. }));
    let mut fetched_io = Vec::new();
    pool.objects.get_range(
        committed_io.info(),
        0,
        committed_io.info().size,
        &mut fetched_io,
    )?;
    assert_eq!(fetched_io, body);

    // 3. Transient ResourceExhausted before commit leaves Pending and succeeds on retry.
    let req_busy = pub_request(
        ds,
        "stream/busy-retry",
        b"req-busy-retry",
        ObjectCondition::Missing,
    );
    let busy_err = pool
        .objects
        .put_object_once_committing(
            &req_busy,
            &mut body.as_slice(),
            |publication| publication.reserve_publication(&req_busy),
            |_publication, _upload, _receipt| {
                Err(Error::ResourceExhausted("outbox backpressure".into()))
            },
        )
        .unwrap_err();
    assert!(matches!(busy_err, Error::ResourceExhausted(_)));

    let committed_busy = pool
        .objects
        .put_object_once(&req_busy, &mut body.as_slice())?;
    assert!(matches!(committed_busy, PutOutcome::Committed { .. }));
    Ok(())
}

struct TrackingReader {
    reads: Cell<usize>,
}

impl TrackingReader {
    fn new() -> Self {
        Self {
            reads: Cell::new(0),
        }
    }
}

impl Read for TrackingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        Ok(0)
    }
}

#[test]
fn check_condition_matches_storage_and_journal_boundaries() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(15);
    let existing = pool
        .objects
        .put_object(
            ds,
            "cond/existing",
            &mut &b"v1"[..],
            ObjectCondition::Missing,
            b"meta-v1",
        )?
        .into_info();
    let other = pool
        .objects
        .put_object(
            ds,
            "cond/other",
            &mut &b"v2"[..],
            ObjectCondition::Missing,
            b"meta-v2",
        )?
        .into_info();
    assert_ne!(existing.version, other.version);

    assert!(check_condition(ObjectCondition::Any, None).is_ok());
    assert!(check_condition(ObjectCondition::Any, Some(&existing)).is_ok());
    assert!(check_condition(ObjectCondition::Missing, None).is_ok());
    assert!(matches!(
        check_condition(ObjectCondition::Missing, Some(&existing)),
        Err(Error::Conflict(msg)) if msg == "object exists"
    ));
    assert!(check_condition(ObjectCondition::Version(existing.version), Some(&existing)).is_ok());
    assert!(matches!(
        check_condition(ObjectCondition::Version(other.version), Some(&existing)),
        Err(Error::Conflict(msg)) if msg == "object version changed"
    ));
    assert!(matches!(
        check_condition(ObjectCondition::Version(existing.version), None),
        Err(Error::Conflict(msg)) if msg == "object version changed"
    ));
    Ok(())
}

#[test]
fn put_object_and_committing_preserve_rejection_timing_and_commit_authority() -> Result<()> {
    let (_dir, pool) = test_pool()?;
    let ds = DatasetId(16);
    let key = "cond/timing";
    let existing = pool
        .objects
        .put_object(
            ds,
            key,
            &mut &b"initial"[..],
            ObjectCondition::Missing,
            b"meta-1",
        )?
        .into_info();
    let other_version = pool
        .objects
        .put_object(
            ds,
            "cond/other-version",
            &mut &b"other"[..],
            ObjectCondition::Missing,
            b"meta-other",
        )?
        .into_info()
        .version;

    // 1. Metadata validation rejects before condition checks, reading input, or commit hooks.
    let oversized_meta = vec![b'x'; MAX_META_BYTES + 1];
    let mut corrupt_s3_meta = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
    corrupt_s3_meta.extend_from_slice(b"{not-json");

    let mut reader = TrackingReader::new();
    let err = pool
        .objects
        .put_object(
            ds,
            key,
            &mut reader,
            ObjectCondition::Missing,
            &oversized_meta,
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
    assert_eq!(reader.reads.get(), 0);

    let err = pool
        .objects
        .put_object_committing(
            ObjectCommitParams {
                dataset: ds,
                key,
                condition: ObjectCondition::Missing,
                metadata: &oversized_meta,
                current: Some(&existing),
            },
            &mut reader,
            |_, _, _| panic!("commit hook must not run on invalid metadata"),
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
    assert_eq!(reader.reads.get(), 0);

    for corrupt_err in [
        pool.objects
            .put_object(ds, key, &mut reader, ObjectCondition::Any, &corrupt_s3_meta)
            .unwrap_err(),
        pool.objects
            .put_object_committing(
                ObjectCommitParams {
                    dataset: ds,
                    key,
                    condition: ObjectCondition::Any,
                    metadata: &corrupt_s3_meta,
                    current: Some(&existing),
                },
                &mut reader,
                |_, _, _| panic!("commit hook must not run on corrupt metadata"),
            )
            .unwrap_err(),
    ] {
        assert!(matches!(corrupt_err, Error::Corruption(_)));
        assert_eq!(reader.reads.get(), 0);
    }

    // 2. Condition rejections happen before reading input or invoking commit hooks.
    let missing_err = pool
        .objects
        .put_object(ds, key, &mut reader, ObjectCondition::Missing, b"meta-2")
        .unwrap_err();
    assert!(matches!(missing_err, Error::Conflict(ref msg) if msg == "object exists"));
    assert_eq!(reader.reads.get(), 0);

    let version_err = pool
        .objects
        .put_object(
            ds,
            key,
            &mut reader,
            ObjectCondition::Version(other_version),
            b"meta-2",
        )
        .unwrap_err();
    assert!(matches!(version_err, Error::Conflict(ref msg) if msg == "object version changed"));
    assert_eq!(reader.reads.get(), 0);

    let absent_version_err = pool
        .objects
        .put_object(
            ds,
            "cond/absent",
            &mut reader,
            ObjectCondition::Version(existing.version),
            b"meta-2",
        )
        .unwrap_err();
    assert!(
        matches!(absent_version_err, Error::Conflict(ref msg) if msg == "object version changed")
    );
    assert_eq!(reader.reads.get(), 0);

    // 3. Commit-time authority still rejects stale caller snapshots and aborts private staging.
    let attempted_op = Cell::new(None);
    let stale_err = pool
        .objects
        .put_object_committing(
            ObjectCommitParams {
                dataset: ds,
                key,
                condition: ObjectCondition::Missing,
                metadata: b"stale-meta",
                current: None,
            },
            &mut &b"stale-body"[..],
            |namespace, request, receipt| {
                attempted_op.set(Some(request.operation_id));
                namespace.commit_object(request, receipt, ObjectCondition::Missing, b"stale-meta")
            },
        )
        .unwrap_err();
    assert!(matches!(stale_err, Error::Conflict(_)));
    let op = attempted_op
        .get()
        .expect("commit hook must run for stale snapshot");
    assert_eq!(stage_kind(&pool, ds, op)?, Some(StageKind::Aborted));
    assert_eq!(manifest_entry_count(&pool, ds, op)?, 0);
    assert_eq!(pool.objects.head_object(ds, key)?.version, existing.version);
    Ok(())
}
