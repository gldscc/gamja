use std::{cell::RefCell, io, rc::Rc};

use super::*;
use crate::validation::decision_cursor;
use contracts::MAX_DECISION_BATCH;
use model::ChunkId;
use model::{DatasetId, OperationId, PreparedReceipt, Result, UploadRequest};
use std::io::{Read, Write};

#[derive(Default)]
struct Fixture {
    events: Vec<&'static str>,
    request: Option<UploadRequest>,
    decision: Option<OperationDecision>,
    content: Option<Vec<u8>>,
    prepare_failure: bool,
    commit_reply_lost: bool,
    commit_unresolved: bool,
    notification_failures: usize,
    scan: Option<Vec<OperationDecision>>,
    outbox_enabled: bool,
    queued: Option<OperationDecision>,
    acknowledgement_failures: usize,
}

type Shared = Rc<RefCell<Fixture>>;
struct Metadata(Shared);
struct Blob(Shared);

impl MetadataPort for Metadata {
    fn decision_outbox(&self) -> Option<&dyn contracts::DecisionOutbox> {
        self.0.borrow().outbox_enabled.then_some(self)
    }
    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.events.push("begin");
        if state.request.as_ref().is_some_and(|old| old != request) {
            return Err(Error::Conflict("operation request changed".into()));
        }
        if state.request.is_none() {
            state.request = Some(request.clone());
            state.decision = Some(OperationDecision::Pending(request.clone()));
        }
        Ok(())
    }

    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        let mut state = self.0.borrow_mut();
        state.events.push("commit");
        if state.commit_unresolved {
            return Err(Error::OutcomeUnknown("decision unavailable".into()));
        }
        let object = CommittedObject {
            dataset_id: request.dataset_id,
            key: request.key.clone(),
            generation: request.expected_generation + 1,
            receipt: receipt.clone(),
        };
        state.decision = Some(OperationDecision::Committed(object.clone()));
        if state.outbox_enabled {
            state.queued = state.decision.clone();
        }
        if state.commit_reply_lost {
            return Err(Error::OutcomeUnknown("commit reply lost".into()));
        }
        Ok(object)
    }

    fn abort_upload(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
        let mut state = self.0.borrow_mut();
        state.events.push("abort");
        if let Some(OperationDecision::Pending(request)) = &state.decision {
            state.decision = Some(OperationDecision::Aborted(request.clone()));
        }
        if state.outbox_enabled {
            state.queued = state.decision.clone();
        }
        state.decision.clone().ok_or(Error::NotFound)
    }

    fn decision(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
        let mut state = self.0.borrow_mut();
        state.events.push("decision");
        state.decision.clone().ok_or(Error::NotFound)
    }

    fn head(&self, _: DatasetId, _: &str) -> Result<CommittedObject> {
        let mut state = self.0.borrow_mut();
        state.events.push("head");
        match &state.decision {
            Some(OperationDecision::Committed(object)) => Ok(object.clone()),
            _ => Err(Error::NotFound),
        }
    }

    fn scan_decisions(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        let mut state = self.0.borrow_mut();
        state.events.push("scan");
        let values = state
            .scan
            .clone()
            .unwrap_or_else(|| state.decision.iter().cloned().collect());
        Ok(values
            .into_iter()
            .filter(|decision| after.is_none_or(|after| decision_cursor(decision).unwrap() > after))
            .take(limit)
            .collect())
    }
}

impl BlobPort for Blob {
    fn prepare(
        &self,
        dataset_id: DatasetId,
        operation_id: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut state = self.0.borrow_mut();
        state.events.push("prepare");
        if state.prepare_failure {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upload interrupted").into());
        }
        // Test data is deliberately tiny; production streaming belongs to the Blob crate.
        let mut content = Vec::new();
        input.read_to_end(&mut content)?;
        if state.content.as_ref().is_some_and(|old| old != &content) {
            return Err(Error::Conflict("operation content changed".into()));
        }
        let receipt = PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash: ChunkId::from_bytes(&content),
            logical_bytes: content.len() as u64,
        };
        state.content = Some(content);
        Ok(receipt)
    }

    fn read_range(
        &self,
        _: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.events.push("read");
        let content = state.content.as_ref().ok_or(Error::NotFound)?;
        output.write_all(&content[offset as usize..(offset + length) as usize])?;
        Ok(())
    }

    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.events.push(match decision {
            OperationDecision::Committed(_) => "finalize",
            OperationDecision::Aborted(_) => "reclaim",
            OperationDecision::Pending(_) => "bad-pending-notification",
        });
        if state.notification_failures > 0 {
            state.notification_failures -= 1;
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "notification lost").into());
        }
        if matches!(decision, OperationDecision::Aborted(_)) {
            state.content = None;
        }
        Ok(())
    }
}

fn request(operation: u128) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(3),
        operation_id: OperationId(operation),
        key: "object".into(),
        expected_generation: 0,
    }
}

fn setup() -> (Storage<Metadata, Blob>, Shared) {
    let state = Rc::new(RefCell::new(Fixture::default()));
    (
        Storage::new(Metadata(state.clone()), Blob(state.clone())),
        state,
    )
}

#[test]
fn uploads_in_durable_order_and_checks_content_on_committed_retry() {
    let (storage, state) = setup();
    let first = storage.upload(&request(1), &mut &b"payload"[..]).unwrap();
    assert!(matches!(first.finalization, Finalization::Applied));
    assert_eq!(
        state.borrow().events,
        ["begin", "prepare", "commit", "finalize"]
    );
    assert!(storage.upload(&request(1), &mut &b"different"[..]).is_err());
    assert!(matches!(
        storage.decision(DatasetId(3), OperationId(1)).unwrap(),
        OperationDecision::Committed(_)
    ));
    assert!(!state.borrow().events.contains(&"reclaim"));
    let mut bytes = Vec::new();
    storage
        .read_range(DatasetId(3), "object", 1, 3, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"ayl");
    assert!(
        storage
            .read_range(DatasetId(3), "object", u64::MAX, 2, &mut bytes)
            .is_err()
    );
    assert!(
        storage
            .read_range(DatasetId(3), "object", 6, 2, &mut bytes)
            .is_err()
    );
}

#[test]
fn prepare_failure_keeps_pending_until_explicit_abort() {
    let (storage, state) = setup();
    state.borrow_mut().prepare_failure = true;
    assert!(storage.upload(&request(1), &mut &b"payload"[..]).is_err());
    assert_eq!(state.borrow().events, ["begin", "prepare"]);
    let batch = storage.reconcile(None, 1).unwrap();
    assert_eq!(batch.pending, 1);
    assert_eq!(batch.applied, 0);
    let aborted = storage.abort(DatasetId(3), OperationId(1)).unwrap();
    assert!(matches!(aborted.decision, OperationDecision::Aborted(_)));
    assert_eq!(state.borrow().events.last(), Some(&"reclaim"));
}

#[test]
fn lost_commit_reply_is_resolved_from_durable_decision() {
    let (storage, state) = setup();
    state.borrow_mut().commit_reply_lost = true;
    let result = storage.upload(&request(1), &mut &b"payload"[..]).unwrap();
    assert_eq!(result.object.receipt.logical_bytes, 7);
    assert_eq!(
        state.borrow().events,
        ["begin", "prepare", "commit", "decision", "finalize"]
    );
}

#[test]
fn unresolved_commit_never_aborts_or_reclaims_prepared_data() {
    let (storage, state) = setup();
    state.borrow_mut().commit_unresolved = true;
    assert!(matches!(
        storage.upload(&request(1), &mut &b"payload"[..]),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(
        state.borrow().events,
        ["begin", "prepare", "commit", "decision"]
    );
    assert!(state.borrow().content.is_some());
    assert!(matches!(
        state.borrow().decision,
        Some(OperationDecision::Pending(_))
    ));
}

#[test]
fn failed_finalization_is_explicit_and_reconcile_replays_it() {
    let (storage, state) = setup();
    state.borrow_mut().notification_failures = 1;
    let uploaded = storage.upload(&request(1), &mut &b"payload"[..]).unwrap();
    assert!(matches!(uploaded.finalization, Finalization::Deferred(_)));
    let mut bytes = Vec::new();
    storage
        .read_range(DatasetId(3), "object", 0, 7, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"payload");
    state.borrow_mut().notification_failures = 1;
    assert!(storage.reconcile(None, 1).is_err());
    assert_eq!(storage.reconcile(None, 1).unwrap().applied, 1);
    let aborted = storage.abort(DatasetId(3), OperationId(1)).unwrap();
    assert!(matches!(aborted.decision, OperationDecision::Committed(_)));
    assert!(!state.borrow().events.contains(&"reclaim"));
}

#[test]
fn reconciliation_is_bounded_and_preserves_pending_operations() {
    let (storage, state) = setup();
    state.borrow_mut().scan = Some(vec![
        OperationDecision::Pending(request(1)),
        OperationDecision::Aborted(request(2)),
        OperationDecision::Pending(request(3)),
    ]);
    assert!(storage.reconcile(None, 0).is_err());
    assert!(storage.reconcile(None, MAX_DECISION_BATCH + 1).is_err());
    let first = storage.reconcile(None, 2).unwrap();
    assert_eq!((first.scanned, first.applied, first.pending), (2, 1, 1));
    let second = storage.reconcile(first.next_cursor, 2).unwrap();
    assert_eq!((second.scanned, second.applied, second.pending), (1, 0, 1));
    assert_eq!(
        storage
            .reconcile(second.next_cursor, 2)
            .unwrap()
            .next_cursor,
        None
    );
    assert!(!state.borrow().events.contains(&"bad-pending-notification"));
    state.borrow_mut().scan = Some(vec![
        OperationDecision::Pending(request(2)),
        OperationDecision::Pending(request(1)),
    ]);
    assert!(matches!(
        storage.reconcile(None, 2),
        Err(Error::Corruption(_))
    ));
}

impl contracts::DecisionOutbox for Metadata {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        let mut state = self.0.borrow_mut();
        state.events.push("outbox_scan");
        Ok(state
            .queued
            .iter()
            .filter(|decision| after.is_none_or(|after| decision_cursor(decision).unwrap() > after))
            .take(limit)
            .cloned()
            .collect())
    }
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.events.push("ack");
        if state.acknowledgement_failures > 0 {
            state.acknowledgement_failures -= 1;
            return Err(io::Error::other("ack unavailable").into());
        }
        if state.decision.as_ref() != Some(decision) {
            return Err(Error::Conflict("wrong decision".into()));
        }
        state.queued = None;
        Ok(())
    }
}

#[test]
fn outbox_retains_failed_delivery_and_ack_failure_without_scanning_history() {
    for ack_failure in [false, true] {
        let state = Rc::new(RefCell::new(Fixture {
            outbox_enabled: true,
            notification_failures: usize::from(!ack_failure),
            acknowledgement_failures: usize::from(ack_failure),
            ..Default::default()
        }));
        let storage = Storage::new(Metadata(state.clone()), Blob(state.clone()));
        let request = UploadRequest {
            dataset_id: DatasetId(1),
            operation_id: OperationId(1),
            key: "key".into(),
            expected_generation: 0,
        };
        let outcome = storage.upload(&request, &mut &b"payload"[..]).unwrap();
        assert!(matches!(outcome.finalization, Finalization::Deferred(_)));
        assert!(state.borrow().queued.is_some());
        let recovered = storage.reconcile_outbox(128).unwrap();
        assert_eq!(recovered.applied, 1);
        assert!(state.borrow().queued.is_none());
        assert_eq!(storage.reconcile_outbox(128).unwrap().scanned, 0);
        assert!(!state.borrow().events.contains(&"scan"));
    }
}

mod committing_hooks {
    use super::*;
    use contracts::{NamespacePort, NamespacePublication};
    use model::{NamespacePage, ObjectCondition, ObjectInfo, PublicationRequest};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct State {
        events: Vec<&'static str>,
        next_op: u128,
        request: Option<UploadRequest>,
        decision: Option<OperationDecision>,
        content: Option<Vec<u8>>,
        publication: Option<ObjectInfo>,
        reserved: Option<UploadRequest>,
        commit_error: Option<fn() -> Error>,
        commit_reply_lost: bool,
    }

    struct SyncMetadata(Arc<Mutex<State>>);
    struct SyncBlob(Arc<Mutex<State>>);

    impl MetadataPort for SyncMetadata {
        fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.events.push("begin");
            if state.request.as_ref().is_some_and(|old| old != request) {
                return Err(Error::Conflict("operation request changed".into()));
            }
            if state.request.is_none() {
                state.request = Some(request.clone());
                state.decision = Some(OperationDecision::Pending(request.clone()));
            }
            Ok(())
        }

        fn commit_upload(
            &self,
            request: &UploadRequest,
            receipt: &PreparedReceipt,
        ) -> Result<CommittedObject> {
            let mut state = self.0.lock().unwrap();
            state.events.push("commit");
            if let Some(error) = state.commit_error.take() {
                return Err(error());
            }
            let object = CommittedObject {
                dataset_id: request.dataset_id,
                key: request.key.clone(),
                generation: request.expected_generation + 1,
                receipt: receipt.clone(),
            };
            state.decision = Some(OperationDecision::Committed(object.clone()));
            if state.commit_reply_lost {
                return Err(Error::OutcomeUnknown("commit reply lost".into()));
            }
            Ok(object)
        }

        fn abort_upload(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
            let mut state = self.0.lock().unwrap();
            state.events.push("abort");
            if let Some(OperationDecision::Pending(request)) = &state.decision {
                state.decision = Some(OperationDecision::Aborted(request.clone()));
            }
            state.decision.clone().ok_or(Error::NotFound)
        }

        fn decision(&self, _: DatasetId, _: OperationId) -> Result<OperationDecision> {
            let mut state = self.0.lock().unwrap();
            state.events.push("decision");
            state.decision.clone().ok_or(Error::NotFound)
        }

        fn head(&self, _: DatasetId, _: &str) -> Result<CommittedObject> {
            let state = self.0.lock().unwrap();
            match &state.decision {
                Some(OperationDecision::Committed(object)) => Ok(object.clone()),
                _ => Err(Error::NotFound),
            }
        }

        fn scan_decisions(
            &self,
            _: Option<OperationCursor>,
            _: usize,
        ) -> Result<Vec<OperationDecision>> {
            Ok(Vec::new())
        }
    }

    impl NamespacePublication for SyncMetadata {
        fn lookup_publication(&self, _: &PublicationRequest) -> Result<Option<ObjectInfo>> {
            let mut state = self.0.lock().unwrap();
            state.events.push("lookup_publication");
            Ok(state.publication.clone())
        }

        fn reserve_publication(&self, request: &PublicationRequest) -> Result<UploadRequest> {
            let mut state = self.0.lock().unwrap();
            state.events.push("reserve_publication");
            if let Some(existing) = &state.reserved {
                return Ok(existing.clone());
            }
            state.next_op += 1;
            let upload = UploadRequest {
                dataset_id: request.dataset_id,
                operation_id: OperationId(state.next_op),
                key: request.key.clone(),
                expected_generation: 0,
            };
            state.reserved = Some(upload.clone());
            Ok(upload)
        }

        fn commit_publication(
            &self,
            request: &PublicationRequest,
            upload: &UploadRequest,
            receipt: &PreparedReceipt,
        ) -> Result<CommittedObject> {
            let committed = self.commit_upload(upload, receipt)?;
            let mut state = self.0.lock().unwrap();
            state.publication = Some(ObjectInfo::from_blob(
                committed.clone(),
                request.application_metadata.clone(),
            )?);
            Ok(committed)
        }
    }

    impl NamespacePort for SyncMetadata {
        fn publication_metadata(&self) -> Option<&dyn NamespacePublication> {
            Some(self)
        }

        fn commit_object(
            &self,
            request: &UploadRequest,
            receipt: &PreparedReceipt,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<CommittedObject> {
            self.commit_upload(request, receipt)
        }

        fn object_metadata(&self, _: DatasetId, _: OperationId) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }

        fn allocate_operation(&self, _: DatasetId) -> Result<OperationId> {
            let mut state = self.0.lock().unwrap();
            state.events.push("allocate");
            state.next_op += 1;
            Ok(OperationId(state.next_op))
        }

        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Ok(())
        }

        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<NamespacePage> {
            Ok(NamespacePage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }

        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    impl BlobPort for SyncBlob {
        fn prepare(
            &self,
            dataset_id: DatasetId,
            operation_id: OperationId,
            input: &mut dyn Read,
        ) -> Result<PreparedReceipt> {
            let mut state = self.0.lock().unwrap();
            state.events.push("prepare");
            let mut content = Vec::new();
            input.read_to_end(&mut content)?;
            let receipt = PreparedReceipt {
                dataset_id,
                operation_id,
                content_hash: ChunkId::from_bytes(&content),
                logical_bytes: content.len() as u64,
            };
            state.content = Some(content);
            Ok(receipt)
        }

        fn read_range(
            &self,
            _: &PreparedReceipt,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            let state = self.0.lock().unwrap();
            let content = state.content.as_ref().ok_or(Error::NotFound)?;
            output.write_all(&content[offset as usize..(offset + length) as usize])?;
            Ok(())
        }

        fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.events.push(match decision {
                OperationDecision::Committed(_) => "finalize",
                OperationDecision::Aborted(_) => "reclaim",
                OperationDecision::Pending(_) => "bad-pending",
            });
            if matches!(decision, OperationDecision::Aborted(_)) {
                state.content = None;
            }
            Ok(())
        }
    }

    fn sync_setup() -> (Storage<SyncMetadata, SyncBlob>, Arc<Mutex<State>>) {
        let state = Arc::new(Mutex::new(State::default()));
        (
            Storage::new(SyncMetadata(state.clone()), SyncBlob(state.clone())),
            state,
        )
    }

    #[test]
    fn put_object_committing_runs_commit_after_prepare_and_honors_current_visibility() {
        let (storage, state) = sync_setup();
        let previous = ObjectInfo::from_blob(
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

        // Precondition rejects Missing before allocating or preparing.
        assert!(matches!(
            storage.put_object_committing(
                DatasetId(7),
                "k",
                &mut &b"body"[..],
                ObjectCondition::Missing,
                b"meta",
                Some(&previous),
                |_, _, _| unreachable!("condition should fail before commit"),
            ),
            Err(Error::Conflict(_))
        ));
        assert!(state.lock().unwrap().events.is_empty());

        // Matching version passes expected_generation from `current` and runs commit strictly after prepare.
        let committed = storage
            .put_object_committing(
                DatasetId(7),
                "k",
                &mut &b"new-body"[..],
                ObjectCondition::Version(previous.version),
                b"new-meta",
                Some(&previous),
                |namespace, upload, receipt| {
                    assert_eq!(upload.expected_generation, 4);
                    assert_eq!(receipt.logical_bytes, 8);
                    assert_eq!(
                        state.lock().unwrap().events,
                        ["allocate", "begin", "prepare"]
                    );
                    state.lock().unwrap().events.push("commit_hook");
                    namespace.commit_object(
                        upload,
                        receipt,
                        ObjectCondition::Version(previous.version),
                        b"new-meta",
                    )
                },
            )
            .unwrap();
        assert_eq!(committed.generation, 5);
        assert_eq!(committed.application_metadata, b"new-meta");
        assert_eq!(
            state.lock().unwrap().events,
            [
                "allocate",
                "begin",
                "prepare",
                "commit_hook",
                "commit",
                "finalize"
            ]
        );
    }

    #[test]
    fn put_object_committing_aborts_on_definite_error_and_preserves_outcome_unknown() {
        // Definite commit conflict aborts the private pending upload and reclaims prepared blob.
        let (storage, state) = sync_setup();
        state.lock().unwrap().commit_error = Some(|| Error::Conflict("generation changed".into()));
        assert!(matches!(
            storage.put_object_committing(
                DatasetId(7),
                "k",
                &mut &b"body"[..],
                ObjectCondition::Any,
                b"meta",
                None,
                |namespace, upload, receipt| {
                    namespace.commit_object(upload, receipt, ObjectCondition::Any, b"meta")
                },
            ),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            state.lock().unwrap().events,
            [
                "allocate", "begin", "prepare", "commit", "decision", "abort", "reclaim"
            ]
        );
        assert!(state.lock().unwrap().content.is_none());

        // Unresolved OutcomeUnknown never aborts or reclaims prepared data.
        let (storage, state) = sync_setup();
        state.lock().unwrap().commit_error =
            Some(|| Error::OutcomeUnknown("commit interrupted".into()));
        assert!(matches!(
            storage.put_object_committing(
                DatasetId(7),
                "k",
                &mut &b"body"[..],
                ObjectCondition::Any,
                b"meta",
                None,
                |namespace, upload, receipt| {
                    namespace.commit_object(upload, receipt, ObjectCondition::Any, b"meta")
                },
            ),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(
            state.lock().unwrap().events,
            ["allocate", "begin", "prepare", "commit", "decision"]
        );
        assert!(state.lock().unwrap().content.is_some());

        // Lost commit reply resolves durable Committed decision and finalizes.
        let (storage, state) = sync_setup();
        state.lock().unwrap().commit_reply_lost = true;
        let resolved = storage
            .put_object_committing(
                DatasetId(7),
                "k",
                &mut &b"body"[..],
                ObjectCondition::Any,
                b"meta",
                None,
                |namespace, upload, receipt| {
                    namespace.commit_object(upload, receipt, ObjectCondition::Any, b"meta")
                },
            )
            .unwrap();
        assert_eq!(resolved.generation, 1);
        assert_eq!(
            state.lock().unwrap().events,
            [
                "allocate", "begin", "prepare", "commit", "decision", "finalize"
            ]
        );
    }

    #[test]
    fn put_object_once_committing_keeps_prepare_outside_hooks_and_replays_idempotently() {
        let (storage, state) = sync_setup();
        let publication = PublicationRequest {
            dataset_id: DatasetId(7),
            key: "pub".into(),
            request_id: ChunkId::from_bytes(b"req-1"),
            signature: ChunkId::from_bytes(b"sig-1"),
            condition: ObjectCondition::Missing,
            application_metadata: b"pub-meta".to_vec(),
        };

        let created = storage
            .put_object_once_committing(
                &publication,
                &mut &b"streamed-body"[..],
                |ledger| {
                    state.lock().unwrap().events.push("reserve_hook");
                    ledger.reserve_publication(&publication)
                },
                |ledger, upload, receipt| {
                    assert_eq!(
                        state.lock().unwrap().events,
                        [
                            "lookup_publication",
                            "reserve_hook",
                            "reserve_publication",
                            "lookup_publication",
                            "begin",
                            "prepare",
                        ]
                    );
                    state.lock().unwrap().events.push("commit_hook");
                    ledger.commit_publication(&publication, upload, receipt)
                },
            )
            .unwrap();
        assert_eq!(created.size, 13);
        assert_eq!(created.application_metadata, b"pub-meta");
        assert_eq!(
            state.lock().unwrap().events,
            [
                "lookup_publication",
                "reserve_hook",
                "reserve_publication",
                "lookup_publication",
                "begin",
                "prepare",
                "commit_hook",
                "commit",
                "finalize",
            ]
        );

        // Idempotent replay short-circuits at lookup without entering reserve, prepare, or commit.
        state.lock().unwrap().events.clear();
        let replayed = storage
            .put_object_once_committing(
                &publication,
                &mut &b"streamed-body"[..],
                |_| unreachable!("already committed publication must not reserve"),
                |_, _, _| unreachable!("already committed publication must not commit"),
            )
            .unwrap();
        assert_eq!(replayed, created);
        assert_eq!(state.lock().unwrap().events, ["lookup_publication"]);
    }
}
