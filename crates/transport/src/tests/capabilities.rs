//! Optional metadata capabilities use the same authenticated real TCP boundary as core ports.
use super::*;
use contracts::{DecisionOutbox, NamespacePublication, ObjectService};
use model::{
    Error, NamespacePage, ObjectCondition, ObjectInfo, OperationCursor, PublicationRequest,
};
use std::sync::atomic::{AtomicUsize, Ordering};
struct Observed {
    inner: Arc<metadata::MetadataStore>,
    capabilities: bool,
    history: AtomicUsize,
}
impl MetadataPort for Observed {
    fn decision_outbox(&self) -> Option<&dyn DecisionOutbox> {
        if self.capabilities {
            self.inner.decision_outbox()
        } else {
            None
        }
    }
    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        self.inner.begin_upload(request)
    }
    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        self.inner.commit_upload(request, receipt)
    }
    fn abort_upload(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationDecision> {
        self.inner.abort_upload(dataset, operation)
    }
    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        self.inner.decision(dataset, operation)
    }
    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        self.inner.head(dataset, key)
    }
    fn scan_decisions(
        &self,
        _: Option<OperationCursor>,
        _: usize,
    ) -> Result<Vec<OperationDecision>> {
        self.history.fetch_add(1, Ordering::SeqCst);
        Err(Error::Corruption(
            "history scans forbidden by this test backend".into(),
        ))
    }
}
impl NamespacePort for Observed {
    fn publication_metadata(&self) -> Option<&dyn NamespacePublication> {
        if self.capabilities {
            self.inner.publication_metadata()
        } else {
            None
        }
    }
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        self.inner.allocate_operation(dataset)
    }
    fn commit_object(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<CommittedObject> {
        self.inner
            .commit_object(request, receipt, condition, metadata)
    }
    fn object_metadata(&self, dataset: DatasetId, operation: OperationId) -> Result<Vec<u8>> {
        self.inner.object_metadata(dataset, operation)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<NamespacePage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}
fn observed(
    expose: bool,
) -> (
    tempfile::TempDir,
    Arc<Observed>,
    ServerHandle,
    MetadataClient,
) {
    let root = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        root.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let backend = Arc::new(Observed {
        inner: pool.metadata(),
        capabilities: expose,
        history: AtomicUsize::new(0),
    });
    let server = start_metadata(config(), backend.clone()).unwrap();
    let client = MetadataClient::new(server.address(), TOKEN).unwrap();
    (root, backend, server, client)
}
fn publication() -> PublicationRequest {
    PublicationRequest {
        dataset_id: DatasetId(7),
        key: "published".into(),
        request_id: ChunkId::from_bytes(b"receiver-id"),
        signature: ChunkId::from_bytes(b"immutable-input-signature"),
        condition: ObjectCondition::Missing,
        application_metadata: b"attrs".to_vec(),
    }
}

#[test]
fn remote_terminal_outbox_drains_without_history_and_storage_uploads_acknowledge() -> Result<()> {
    let (_root, backend, server, metadata) = observed(true);
    let (_blob_root, _blob_backend, blob_server, blob) = blob_server();
    assert!(metadata.decision_outbox().is_some());
    let r = request(OperationId(1), "queued-commit");
    metadata.begin_upload(&r)?;
    let receipt = blob.prepare(r.dataset_id, r.operation_id, &mut &b"data"[..])?;
    let committed = OperationDecision::Committed(metadata.commit_upload(&r, &receipt)?);
    let aborted_request = request(OperationId(2), "queued-abort");
    metadata.begin_upload(&aborted_request)?;
    let aborted =
        metadata.abort_upload(aborted_request.dataset_id, aborted_request.operation_id)?;
    let pending = request(OperationId(3), "still-pending");
    metadata.begin_upload(&pending)?;
    assert_eq!(metadata.scan_outbox(None, 1)?, vec![committed.clone()]);
    assert_eq!(
        metadata.scan_outbox(Some((r.dataset_id, r.operation_id)), 1)?,
        vec![aborted.clone()]
    );
    assert!(matches!(
        metadata.scan_outbox(None, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        metadata.scan_outbox(None, 129),
        Err(Error::InvalidArgument(_))
    ));
    let storage = storage::Storage::new(metadata.clone(), blob.clone());
    assert_eq!(storage.reconcile_outbox(1)?.applied, 1);
    assert_eq!(metadata.scan_outbox(None, 128)?, vec![aborted]);
    assert_eq!(storage.reconcile_outbox(128)?.applied, 1);
    assert!(metadata.scan_outbox(None, 128)?.is_empty());
    assert!(matches!(
        metadata.decision(pending.dataset_id, pending.operation_id)?,
        OperationDecision::Pending(_)
    ));
    metadata.acknowledge(&committed)?;
    for i in 10..16 {
        let r = request(OperationId(i), &format!("remote-{i}"));
        assert!(matches!(
            storage
                .upload(&r, &mut &b"real remote body"[..])?
                .finalization,
            storage::Finalization::Applied
        ));
        assert!(backend.inner.scan_outbox(None, 128)?.is_empty());
    }
    let stopped = storage.abort(pending.dataset_id, pending.operation_id)?;
    assert!(matches!(
        stopped.finalization,
        storage::Finalization::Applied
    ));
    assert!(backend.inner.scan_outbox(None, 128)?.is_empty());
    assert_eq!(backend.history.load(Ordering::SeqCst), 0);
    drop(storage);
    server.shutdown()?;
    blob_server.shutdown()?;
    Ok(())
}

#[test]
fn acknowledgements_reject_unknown_pending_mismatch_and_invalid_wire_decisions() -> Result<()> {
    let (_root, backend, server, metadata) = observed(true);
    let r = request(OperationId(7), "abort");
    metadata.begin_upload(&r)?;
    let aborted = metadata.abort_upload(r.dataset_id, r.operation_id)?;
    assert!(matches!(
        metadata.acknowledge(&OperationDecision::Aborted(request(
            OperationId(999),
            "unknown"
        ))),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        metadata.acknowledge(&OperationDecision::Aborted(request(
            r.operation_id,
            "wrong-key"
        ))),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        metadata.acknowledge(&OperationDecision::Pending(r.clone())),
        Err(Error::InvalidArgument(_))
    ));
    for tag in [0, 255] {
        let mut e = Encoder::request(wire::ACKNOWLEDGE);
        e.u8(tag);
        if tag == 0 {
            e.request_value(&r)?;
        }
        let response = raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?;
        assert!(response.starts_with(b"HTTP/1.1 400"));
    }
    let mut e = Encoder::request(wire::ACKNOWLEDGE);
    e.decision(&aborted)?;
    e.u8(9);
    assert!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?
            .starts_with(b"HTTP/1.1 400")
    );
    let mut e = Encoder::request(wire::ACKNOWLEDGE);
    e.decision(&aborted)?;
    assert!(
        raw(server.address(), "/v1/metadata", &e.finish()?, None)?.starts_with(b"HTTP/1.1 401")
    );
    assert_eq!(backend.inner.scan_outbox(None, 128)?, vec![aborted.clone()]);
    metadata.acknowledge(&aborted)?;
    assert!(backend.inner.scan_outbox(None, 128)?.is_empty());
    server.shutdown()?;
    Ok(())
}

#[test]
fn basic_backend_advertises_no_optional_capabilities_and_never_falls_back_to_history() -> Result<()>
{
    let (_root, backend, server, metadata) = observed(false);
    assert!(metadata.decision_outbox().is_none());
    assert!(metadata.publication_metadata().is_none());
    assert!(matches!(
        metadata.scan_outbox(None, 1),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        metadata.acknowledge(&OperationDecision::Aborted(request(OperationId(1), "key"))),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        metadata.lookup_publication(&publication()),
        Err(Error::InvalidArgument(_))
    ));
    let mut e = Encoder::request(wire::SCAN_OUTBOX);
    e.u8(0);
    e.u32(1);
    assert!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?
            .starts_with(b"HTTP/1.1 400")
    );
    let (_blob_root, _blob_backend, blob_server, blob) = blob_server();
    let storage = storage::Storage::new(metadata, blob);
    assert!(storage.publication().is_none());
    assert!(matches!(
        storage.reconcile_outbox(1),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(backend.history.load(Ordering::SeqCst), 0);
    drop(storage);
    server.shutdown()?;
    blob_server.shutdown()?;
    Ok(())
}

#[test]
fn publication_receiver_reserves_commits_and_replays_exact_results_across_namespace_changes()
-> Result<()> {
    let (_root, backend, server, metadata) = observed(true);
    let (_blob_root, _blob_backend, blob_server, blob) = blob_server();
    assert!(metadata.publication_metadata().is_some());
    let publication = publication();
    assert!(metadata.lookup_publication(&publication)?.is_none());
    let reserved = metadata.reserve_publication(&publication)?;
    assert_eq!(metadata.reserve_publication(&publication)?, reserved);
    let receipt = blob.prepare(
        reserved.dataset_id,
        reserved.operation_id,
        &mut &b"published payload"[..],
    )?;
    let mut e = Encoder::request(wire::COMMIT_PUBLICATION);
    e.publication_request(&publication)?;
    e.request_value(&reserved)?;
    e.receipt(&receipt);
    lost_reply(server.address(), "/v1/metadata", &e.finish()?)?;
    let committed = metadata.commit_publication(&publication, &reserved, &receipt)?;
    assert_eq!(
        metadata.commit_publication(&publication, &reserved, &receipt)?,
        committed
    );
    let original = ObjectInfo::from_blob(committed, publication.application_metadata.clone())?;
    assert_eq!(
        metadata.lookup_publication(&publication)?,
        Some(original.clone())
    );
    let storage = storage::Storage::new(metadata.clone(), blob);
    assert!(storage.publication().is_some());
    assert_eq!(storage.reconcile_outbox(128)?.applied, 1);
    metadata.delete_object(
        publication.dataset_id,
        &publication.key,
        ObjectCondition::Any,
    )?;
    storage.put_object(
        publication.dataset_id,
        &publication.key,
        &mut &b"replacement body"[..],
        ObjectCondition::Missing,
        b"different attrs",
    )?;
    assert_eq!(
        storage
            .publication()
            .unwrap()
            .put_object_once(&publication, &mut std::io::empty())?,
        original
    );
    let mut changed = publication.clone();
    changed.signature = ChunkId::from_bytes(b"different input");
    assert!(matches!(
        metadata.lookup_publication(&changed),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        metadata.reserve_publication(&changed),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        metadata.commit_publication(&changed, &reserved, &receipt),
        Err(Error::Conflict(_))
    ));
    assert_eq!(backend.history.load(Ordering::SeqCst), 0);
    assert!(backend.inner.scan_outbox(None, 128)?.is_empty());
    drop(storage);
    server.shutdown()?;
    blob_server.shutdown()?;
    Ok(())
}
