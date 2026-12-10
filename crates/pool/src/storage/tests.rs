#![allow(clippy::disallowed_types)]
use std::{
    io::{self, Read, Write},
    sync::{Arc, Mutex},
};

use super::{validation::decision_cursor, *};
use contracts::{DecisionOutbox, MAX_DECISION_BATCH, NamespacePort, NamespacePublication};
use model::{
    ChunkId, DatasetId, ObjectCommit, ObjectCondition, ObjectInfo, ObjectMutation, ObjectPage,
    OperationId, PreparedReceipt, PublicationRequest, Result, UploadRequest,
};

#[derive(Default)]
pub(super) struct Fixture {
    pub(super) events: Vec<&'static str>,
    pub(super) next_op: u128,
    pub(super) request: Option<UploadRequest>,
    pub(super) decision: Option<OperationDecision>,
    pub(super) content: Option<Vec<u8>>,
    pub(super) prepare_failure: bool,
    pub(super) commit_reply_lost: bool,
    pub(super) commit_unresolved: bool,
    pub(super) commit_error: Option<fn() -> Error>,
    pub(super) notification_failures: usize,
    pub(super) fail_notification_op: Option<OperationId>,
    pub(super) outbox_override: Option<Vec<OperationDecision>>,
    pub(super) queued: Option<OperationDecision>,
    pub(super) acknowledgement_failures: usize,
    pub(super) publication: Option<ObjectInfo>,
    pub(super) reserved: Option<UploadRequest>,
    pub(super) listing: Option<ObjectPage>,
}

pub(super) type Shared = Arc<Mutex<Fixture>>;
pub(super) struct Metadata(Shared);
pub(super) struct Blob(Shared);

impl MetadataPort for Metadata {
    fn decision_outbox(&self) -> &dyn DecisionOutbox {
        self
    }
    fn begin_upload(&self, req: &UploadRequest) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.events.push("begin");
        if s.request.as_ref().is_some_and(|old| old != req) {
            return Err(Error::Conflict("operation request changed".into()));
        }
        if s.request.is_none() {
            s.request = Some(req.clone());
            s.decision = Some(OperationDecision::Pending(req.clone()));
        }
        Ok(())
    }
    fn commit_upload(
        &self,
        req: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<ObjectCommit> {
        let mut s = self.0.lock().unwrap();
        s.events.push("commit");
        if let Some(err) = s.commit_error.take() {
            return Err(err());
        }
        if s.commit_unresolved {
            return Err(Error::OutcomeUnknown("decision unavailable".into()));
        }
        let obj = CommittedObject {
            dataset_id: req.dataset_id,
            key: req.key.clone(),
            generation: req.expected_generation + 1,
            receipt: receipt.clone(),
        };
        s.decision = Some(OperationDecision::Committed(obj.clone()));
        s.queued = s.decision.clone();
        if s.commit_reply_lost {
            return Err(Error::OutcomeUnknown("commit reply lost".into()));
        }
        Ok(ObjectCommit::applied(obj))
    }
    fn abort_upload(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
        let mut s = self.0.lock().unwrap();
        s.events.push("abort");
        if let Some(OperationDecision::Pending(req)) = &s.decision {
            s.decision = Some(OperationDecision::Aborted(req.clone()));
        }
        s.queued = s.decision.clone();
        s.decision.clone().ok_or(Error::NotFound)
    }
    fn decision(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
        let mut s = self.0.lock().unwrap();
        s.events.push("decision");
        s.decision.clone().ok_or(Error::NotFound)
    }
    fn head(&self, _: DatasetId, _: &str) -> Result<CommittedObject> {
        let mut s = self.0.lock().unwrap();
        s.events.push("head");
        match &s.decision {
            Some(OperationDecision::Committed(obj)) => Ok(obj.clone()),
            _ => Err(Error::NotFound),
        }
    }
}

impl DecisionOutbox for Metadata {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        let mut s = self.0.lock().unwrap();
        s.events.push("outbox_scan");
        let vals = s
            .outbox_override
            .clone()
            .unwrap_or_else(|| s.queued.iter().cloned().collect());
        Ok(vals
            .into_iter()
            .filter(|d| after.is_none_or(|a| decision_cursor(d).unwrap() > a))
            .take(limit)
            .collect())
    }
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.events.push("ack");
        if s.acknowledgement_failures > 0 {
            s.acknowledgement_failures -= 1;
            return Err(io::Error::other("ack unavailable").into());
        }
        if let Some(queue) = s.outbox_override.as_mut() {
            queue.retain(|queued| queued != decision);
            return Ok(());
        }
        if s.decision.as_ref() != Some(decision) {
            return Err(Error::Conflict("wrong decision".into()));
        }
        s.queued = None;
        Ok(())
    }
}

impl NamespacePublication for Metadata {
    fn lookup_publication(&self, _: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let mut s = self.0.lock().unwrap();
        s.events.push("lookup_publication");
        Ok(s.publication.clone())
    }
    fn reserve_publication(&self, req: &PublicationRequest) -> Result<UploadRequest> {
        let mut s = self.0.lock().unwrap();
        s.events.push("reserve_publication");
        if let Some(existing) = &s.reserved {
            return Ok(existing.clone());
        }
        s.next_op += 1;
        let u = UploadRequest {
            dataset_id: req.dataset_id,
            operation_id: OperationId(s.next_op),
            key: req.key.clone(),
            expected_generation: 0,
        };
        s.reserved = Some(u.clone());
        Ok(u)
    }
    fn commit_publication(
        &self,
        req: &PublicationRequest,
        upload: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<ObjectCommit> {
        let committed = self.commit_upload(upload, receipt)?;
        let mut s = self.0.lock().unwrap();
        s.publication = Some(ObjectInfo::from_blob(
            committed.object.clone(),
            req.application_metadata.clone(),
        )?);
        Ok(committed)
    }
}

impl NamespacePort for Metadata {
    fn publication_metadata(&self) -> &dyn NamespacePublication {
        self
    }
    fn commit_object(
        &self,
        req: &UploadRequest,
        receipt: &PreparedReceipt,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<ObjectCommit> {
        self.commit_upload(req, receipt)
    }
    fn object_metadata(&self, _: DatasetId, _: OperationId) -> Result<Vec<u8>> {
        self.0.lock().unwrap().events.push("object_metadata");
        Err(Error::NotFound)
    }
    fn allocate_operation(&self, _: DatasetId) -> Result<OperationId> {
        let mut s = self.0.lock().unwrap();
        s.events.push("allocate");
        s.next_op += 1;
        Ok(OperationId(s.next_op))
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Ok(())
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        let mut s = self.0.lock().unwrap();
        s.events.push("list");
        Ok(s.listing.clone().unwrap_or(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        }))
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

impl BlobPort for Blob {
    fn prepare_with_size(
        &self,
        dataset_id: DatasetId,
        operation_id: OperationId,
        input: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let mut s = self.0.lock().unwrap();
        s.events.push("prepare");
        if s.prepare_failure {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upload interrupted").into());
        }
        let mut content = Vec::new();
        input.read_to_end(&mut content)?;
        if s.content.as_ref().is_some_and(|old| old != &content) {
            return Err(Error::Conflict("operation content changed".into()));
        }
        let receipt = PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash: ChunkId::from_bytes(&content),
            logical_bytes: content.len() as u64,
        };
        s.content = Some(content);
        Ok(contracts::PreparedBlob {
            stored_bytes: receipt.logical_bytes,
            receipt,
        })
    }
    fn read_range(
        &self,
        _: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.events.push("read");
        let content = s.content.as_ref().ok_or(Error::NotFound)?;
        output.write_all(&content[offset as usize..(offset + length) as usize])?;
        Ok(())
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.events.push(match decision {
            OperationDecision::Committed(_) => "finalize",
            OperationDecision::Aborted(_) => "reclaim",
            OperationDecision::Pending(_) => "bad-pending-notification",
        });
        if s.notification_failures > 0 {
            s.notification_failures -= 1;
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "notification lost").into());
        }
        if s.fail_notification_op
            .is_some_and(|op| decision_cursor(decision).is_ok_and(|(_, id)| id == op))
        {
            s.fail_notification_op = None;
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "notification lost").into());
        }
        if matches!(decision, OperationDecision::Aborted(_)) {
            s.content = None;
        }
        Ok(())
    }
}

pub(super) fn req(op: u128) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(3),
        operation_id: OperationId(op),
        key: "object".into(),
        expected_generation: 0,
    }
}

pub(super) fn setup() -> (Storage<Metadata, Blob>, Shared) {
    let s = Arc::new(Mutex::new(Fixture::default()));
    (Storage::new(Metadata(s.clone()), Blob(s.clone())), s)
}

#[test]
fn upload_durable_order_retry_prepare_abort_and_lost_commit_reply() {
    let (st, s) = setup();
    let first = st.upload(&req(1), &mut &b"payload"[..]).unwrap();
    assert!(matches!(first.finalization, Finalization::Applied));
    assert_eq!(
        s.lock().unwrap().events,
        ["begin", "prepare", "commit", "finalize", "ack"]
    );
    assert!(st.upload(&req(1), &mut &b"different"[..]).is_err());
    assert!(matches!(
        st.decision(DatasetId(3), OperationId(1)).unwrap(),
        OperationDecision::Committed(_)
    ));
    assert!(!s.lock().unwrap().events.contains(&"reclaim"));

    let mut out = Vec::new();
    st.read_range(DatasetId(3), "object", 1, 3, &mut out)
        .unwrap();
    assert_eq!(out, b"ayl");
    assert!(
        st.read_range(DatasetId(3), "object", u64::MAX, 2, &mut out)
            .is_err()
    );
    assert!(
        st.read_range(DatasetId(3), "object", 6, 2, &mut out)
            .is_err()
    );

    // Prepare failure stays pending until explicit abort.
    let (st, s) = setup();
    s.lock().unwrap().prepare_failure = true;
    assert!(st.upload(&req(1), &mut &b"payload"[..]).is_err());
    assert_eq!(s.lock().unwrap().events, ["begin", "prepare"]);
    assert_eq!(st.reconcile_outbox(1).unwrap().applied, 0);
    assert!(matches!(
        st.abort(DatasetId(3), OperationId(1)).unwrap().decision,
        OperationDecision::Aborted(_)
    ));
    assert!(s.lock().unwrap().events.contains(&"reclaim"));

    // Lost commit reply resolves from durable decision.
    let (st, s) = setup();
    s.lock().unwrap().commit_reply_lost = true;
    assert_eq!(
        st.upload(&req(1), &mut &b"payload"[..])
            .unwrap()
            .object
            .receipt
            .logical_bytes,
        7
    );
    assert_eq!(
        s.lock().unwrap().events,
        ["begin", "prepare", "commit", "decision", "finalize", "ack"]
    );

    // Unresolved commit never aborts or reclaims prepared data.
    let (st, s) = setup();
    s.lock().unwrap().commit_unresolved = true;
    assert!(matches!(
        st.upload(&req(1), &mut &b"payload"[..]),
        Err(Error::OutcomeUnknown(_))
    ));
    let g = s.lock().unwrap();
    assert_eq!(g.events, ["begin", "prepare", "commit", "decision"]);
    assert!(g.content.is_some() && matches!(g.decision, Some(OperationDecision::Pending(_))));
}

#[test]
fn outbox_replays_deferred_finalization_with_bounds_and_order_checks() {
    let (st, s) = setup();
    s.lock().unwrap().notification_failures = 1;
    assert!(matches!(
        st.upload(&req(1), &mut &b"payload"[..])
            .unwrap()
            .finalization,
        Finalization::Deferred(_)
    ));
    s.lock().unwrap().notification_failures = 1;
    assert!(st.reconcile_outbox(1).is_err());
    assert_eq!(st.reconcile_outbox(1).unwrap().applied, 1);
    assert!(matches!(
        st.abort(DatasetId(3), OperationId(1)).unwrap().decision,
        OperationDecision::Committed(_)
    ));

    // Bounded outbox rejects invalid limits, pending entries, and unordered cursors.
    let (st, s) = setup();
    assert!(
        st.reconcile_outbox(0).is_err() && st.reconcile_outbox(MAX_DECISION_BATCH + 1).is_err()
    );
    s.lock().unwrap().outbox_override = Some(vec![OperationDecision::Pending(req(1))]);
    assert!(matches!(st.reconcile_outbox(2), Err(Error::Corruption(_))));
    assert!(
        !s.lock()
            .unwrap()
            .events
            .contains(&"bad-pending-notification")
    );
    s.lock().unwrap().outbox_override = Some(vec![
        OperationDecision::Aborted(req(2)),
        OperationDecision::Aborted(req(1)),
    ]);
    assert!(matches!(st.reconcile_outbox(2), Err(Error::Corruption(_))));

    // Outbox retains failed delivery & ack failure without scanning history.
    for ack_fail in [false, true] {
        let (st, s) = setup();
        {
            let mut g = s.lock().unwrap();
            g.notification_failures = usize::from(!ack_fail);
            g.acknowledgement_failures = usize::from(ack_fail);
        }
        let mut r = req(1);
        r.dataset_id = DatasetId(1);
        r.key = "key".into();
        assert!(matches!(
            st.upload(&r, &mut &b"payload"[..]).unwrap().finalization,
            Finalization::Deferred(_)
        ));
        assert_eq!(st.reconcile_outbox(128).unwrap().applied, 1);
        let g = s.lock().unwrap();
        assert!(g.queued.is_none());
    }
}

#[test]
fn put_object_committing_and_once_enforce_order_abort_outcome_unknown_and_replay() {
    let mk_params = |cond, meta: &'static [u8], cur| ObjectCommitParams {
        dataset: DatasetId(7),
        key: "k",
        condition: cond,
        metadata: meta,
        current: cur,
    };
    let (st, s) = setup();
    let prev = ObjectInfo::from_blob(
        CommittedObject {
            dataset_id: DatasetId(7),
            key: "k".into(),
            generation: 4,
            receipt: PreparedReceipt {
                dataset_id: DatasetId(7),
                operation_id: OperationId(99),
                content_hash: ChunkId::from_bytes(b"old"),
                logical_bytes: 3,
            },
        },
        b"old-meta".to_vec(),
    )
    .unwrap();

    // Missing precondition rejects before allocating or preparing.
    let res = st.put_object_committing(
        mk_params(ObjectCondition::Missing, b"meta", Some(&prev)),
        &mut &b"body"[..],
        |_, _, _| unreachable!("condition should fail before commit"),
    );
    assert!(matches!(res, Err(Error::Conflict(_))) && s.lock().unwrap().events.is_empty());

    // Matching version passes expected_generation and runs commit strictly after prepare.
    let committed = st
        .put_object_committing(
            mk_params(
                ObjectCondition::Version(prev.version),
                b"new-meta",
                Some(&prev),
            ),
            &mut &b"new-body"[..],
            |ns, u, r| {
                assert_eq!((u.expected_generation, r.logical_bytes), (4, 8));
                assert_eq!(s.lock().unwrap().events, ["allocate", "begin", "prepare"]);
                s.lock().unwrap().events.push("commit_hook");
                ns.commit_object(u, r, ObjectCondition::Version(prev.version), b"new-meta")
            },
        )
        .unwrap();
    assert_eq!(committed.info().generation, 5);
    assert_eq!(committed.info().mutation, Some(ObjectMutation::Replaced));
    assert_eq!(
        s.lock().unwrap().events,
        [
            "allocate",
            "begin",
            "prepare",
            "commit_hook",
            "commit",
            "finalize",
            "ack"
        ]
    );

    // Definite conflict aborts; unresolved OutcomeUnknown preserves data; lost reply resolves.
    for (err, expect_kept) in [
        (
            Some((|| Error::Conflict("gen".into())) as fn() -> Error),
            false,
        ),
        (
            Some((|| Error::OutcomeUnknown("io".into())) as fn() -> Error),
            true,
        ),
    ] {
        let (st, s) = setup();
        s.lock().unwrap().commit_error = err;
        let r = st.put_object_committing(
            mk_params(ObjectCondition::Any, b"meta", None),
            &mut &b"body"[..],
            |ns, u, r| ns.commit_object(u, r, ObjectCondition::Any, b"meta"),
        );
        assert!(r.is_err());
        assert_eq!(s.lock().unwrap().content.is_some(), expect_kept);
    }

    let (st, s) = setup();
    s.lock().unwrap().commit_reply_lost = true;
    let resolved = st
        .put_object_committing(
            mk_params(ObjectCondition::Any, b"meta", None),
            &mut &b"body"[..],
            |ns, u, r| ns.commit_object(u, r, ObjectCondition::Any, b"meta"),
        )
        .unwrap();
    assert_eq!(resolved.info().generation, 1);
    // The durable decision alone cannot attribute the commit to this call: outcome unknown.
    assert_eq!(resolved.info().mutation, None);

    // Idempotent publication keeps prepare outside hooks and replays on retry.
    let (st, s) = setup();
    let pub_req = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "pub".into(),
        request_id: ChunkId::from_bytes(b"req-1"),
        signature: ChunkId::from_bytes(b"sig-1"),
        condition: ObjectCondition::Missing,
        application_metadata: b"pub-meta".to_vec(),
    };
    let created = st
        .put_object_once_committing(
            &pub_req,
            &mut &b"streamed-body"[..],
            |l| {
                s.lock().unwrap().events.push("reserve_hook");
                l.reserve_publication(&pub_req)
            },
            |l, u, r| {
                s.lock().unwrap().events.push("commit_hook");
                l.commit_publication(&pub_req, u, r)
            },
        )
        .unwrap();
    assert!(matches!(
        created,
        model::PutOutcome::Committed {
            stored_bytes: 13,
            ..
        }
    ));
    assert_eq!(created.info().size, 13);
    assert_eq!(created.info().mutation, Some(ObjectMutation::Created));
    s.lock().unwrap().events.clear();
    let replayed = st
        .put_object_once_committing(
            &pub_req,
            &mut &b"streamed-body"[..],
            |_| unreachable!(),
            |_, _, _| unreachable!(),
        )
        .unwrap();
    assert!(matches!(replayed, model::PutOutcome::Replayed { .. }));
    assert_eq!(replayed.info(), created.info());
    assert_eq!(replayed.info().mutation, Some(ObjectMutation::Replayed));
    assert_eq!(s.lock().unwrap().events, ["lookup_publication"]);

    // A concurrent caller can miss both lookups and still lose the publication transaction:
    // the outcome is the one the transactional commit owner reports, never a fresh mutation.
    let (st, _s) = setup();
    let raced = st
        .put_object_once_committing(
            &pub_req,
            &mut &b"streamed-body"[..],
            |l| l.reserve_publication(&pub_req),
            |l, u, r| {
                let winner = l.commit_publication(&pub_req, u, r)?;
                assert_eq!(winner.mutation, ObjectMutation::Created);
                Ok(ObjectCommit::replayed(winner.object))
            },
        )
        .unwrap();
    assert!(matches!(raced, model::PutOutcome::Replayed { .. }));
    assert_eq!(raced.info().mutation, Some(ObjectMutation::Replayed));
}

#[test]
fn list_objects_returns_namespace_page_without_operation_history_reads() {
    use contracts::ObjectService;
    let (st, s) = setup();
    let object = |op: u128, key: &str, meta: &[u8]| {
        let request = UploadRequest {
            key: key.into(),
            ..req(op)
        };
        let receipt = PreparedReceipt {
            dataset_id: request.dataset_id,
            operation_id: request.operation_id,
            content_hash: ChunkId::from_bytes(key.as_bytes()),
            logical_bytes: key.len() as u64,
        };
        let committed = CommittedObject {
            dataset_id: request.dataset_id,
            key: request.key,
            generation: 1,
            receipt,
        };
        ObjectInfo::from_blob(committed, meta.to_vec()).unwrap()
    };
    let page = ObjectPage {
        objects: vec![object(9, "a/1", b"meta-1"), object(4, "a/2", b"")],
        next_cursor: Some("a/2".into()),
    };
    s.lock().unwrap().listing = Some(page.clone());
    assert_eq!(st.list_objects(DatasetId(3), "a/", None, 2).unwrap(), page);
    s.lock().unwrap().listing = None;
    let empty = st.list_objects(DatasetId(3), "b/", None, 1).unwrap();
    assert!(empty.objects.is_empty() && empty.next_cursor.is_none());
    assert_eq!(s.lock().unwrap().events, ["list", "list"]);
}
