use super::*;
use contracts::{DecisionOutbox, NamespacePublication, ObjectService};
use model::{
    Error, NamespacePage, ObjectCondition, ObjectInfo, OperationCursor, PublicationRequest,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Observed {
    inner: Arc<metadata::MetadataStore>,
    caps: bool,
    history: AtomicUsize,
}
impl MetadataPort for Observed {
    fn decision_outbox(&self) -> Option<&dyn DecisionOutbox> {
        self.caps.then(|| self.inner.decision_outbox()).flatten()
    }
    fn begin_upload(&self, r: &UploadRequest) -> Result<()> {
        self.inner.begin_upload(r)
    }
    fn commit_upload(&self, r: &UploadRequest, p: &PreparedReceipt) -> Result<CommittedObject> {
        self.inner.commit_upload(r, p)
    }
    fn abort_upload(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        self.inner.abort_upload(d, o)
    }
    fn decision(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        self.inner.decision(d, o)
    }
    fn head(&self, d: DatasetId, k: &str) -> Result<CommittedObject> {
        self.inner.head(d, k)
    }
    fn scan_decisions(
        &self,
        _: Option<OperationCursor>,
        _: usize,
    ) -> Result<Vec<OperationDecision>> {
        self.history.fetch_add(1, Ordering::SeqCst);
        Err(Error::Corruption("history scans forbidden".into()))
    }
}
impl NamespacePort for Observed {
    fn publication_metadata(&self) -> Option<&dyn NamespacePublication> {
        self.caps
            .then(|| self.inner.publication_metadata())
            .flatten()
    }
    fn allocate_operation(&self, d: DatasetId) -> Result<OperationId> {
        self.inner.allocate_operation(d)
    }
    fn commit_object(
        &self,
        r: &UploadRequest,
        p: &PreparedReceipt,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<CommittedObject> {
        self.inner.commit_object(r, p, c, m)
    }
    fn object_metadata(&self, d: DatasetId, o: OperationId) -> Result<Vec<u8>> {
        self.inner.object_metadata(d, o)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(
        &self,
        d: DatasetId,
        p: &str,
        a: Option<&str>,
        l: usize,
    ) -> Result<NamespacePage> {
        self.inner.list_objects(d, p, a, l)
    }
    fn rename_object(&self, d: DatasetId, s: &str, dst: &str) -> Result<()> {
        self.inner.rename_object(d, s, dst)
    }
}

fn observed(
    caps: bool,
) -> (
    tempfile::TempDir,
    Arc<Observed>,
    ServerHandle,
    MetadataClient,
) {
    let (dir, pool) = mk_pool();
    let be = Arc::new(Observed {
        inner: pool.metadata(),
        caps,
        history: AtomicUsize::new(0),
    });
    let srv = start_metadata(config(), be.clone()).unwrap();
    let cli = MetadataClient::new(srv.address(), TOKEN).unwrap();
    (dir, be, srv, cli)
}

#[test]
fn optional_metadata_capabilities_outbox_publication_and_absent_fallback() -> Result<()> {
    let (_d1, be, srv, meta) = observed(true);
    let (_d2, _bb, blob_srv, blob) = blob_server();
    assert!(meta.decision_outbox().is_some() && meta.publication_metadata().is_some());

    let (r, ab_req, pend) = (
        request(OperationId(1), "queued-commit"),
        request(OperationId(2), "queued-abort"),
        request(OperationId(3), "still-pending"),
    );
    for req in [&r, &ab_req, &pend] {
        meta.begin_upload(req)?;
    }
    let rcpt = blob.prepare(r.dataset_id, r.operation_id, &mut &b"data"[..])?;
    let comm = OperationDecision::Committed(meta.commit_upload(&r, &rcpt)?);
    let aborted = meta.abort_upload(ab_req.dataset_id, ab_req.operation_id)?;
    assert_eq!(meta.scan_outbox(None, 1)?, vec![comm.clone()]);
    assert_eq!(
        meta.scan_outbox(Some((r.dataset_id, r.operation_id)), 1)?,
        vec![aborted.clone()]
    );
    assert!(matches!(
        meta.scan_outbox(None, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        meta.acknowledge(&OperationDecision::Aborted(request(OperationId(999), "u"))),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        meta.acknowledge(&OperationDecision::Pending(pend.clone())),
        Err(Error::InvalidArgument(_))
    ));

    let st = pool::storage::Storage::new(meta.clone(), blob.clone());
    assert!(
        st.publication().is_some()
            && st.reconcile_outbox(1)?.applied == 1
            && st.reconcile_outbox(128)?.applied == 1
    );
    assert!(meta.scan_outbox(None, 128)?.is_empty());
    meta.acknowledge(&comm)?;
    assert!(matches!(
        st.upload(&request(OperationId(10), "r10"), &mut &b"body"[..])?
            .finalization,
        pool::storage::Finalization::Applied
    ));
    assert!(matches!(
        st.abort(pend.dataset_id, pend.operation_id)?.finalization,
        pool::storage::Finalization::Applied
    ));

    let pub_req = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "published".into(),
        request_id: ChunkId::from_bytes(b"id"),
        signature: ChunkId::from_bytes(b"sig"),
        condition: ObjectCondition::Missing,
        application_metadata: b"attrs".to_vec(),
    };
    let res = meta.reserve_publication(&pub_req)?;
    assert_eq!(meta.reserve_publication(&pub_req)?, res);
    let pr = blob.prepare(res.dataset_id, res.operation_id, &mut &b"pub"[..])?;
    let mut e = Encoder::request(wire::COMMIT_PUBLICATION);
    e.publication_request(&pub_req)?;
    e.request_value(&res)?;
    e.receipt(&pr);
    lost_reply(srv.address(), "/v1/metadata", &e.finish()?)?;
    let pc = meta.commit_publication(&pub_req, &res, &pr)?;
    let orig = ObjectInfo::from_blob(pc, pub_req.application_metadata.clone())?;
    assert_eq!(meta.lookup_publication(&pub_req)?, Some(orig.clone()));
    assert_eq!(st.reconcile_outbox(128)?.applied, 1);
    meta.delete_object(pub_req.dataset_id, &pub_req.key, ObjectCondition::Any)?;
    st.put_object(
        pub_req.dataset_id,
        &pub_req.key,
        &mut &b"repl"[..],
        ObjectCondition::Missing,
        b"diff",
    )?;
    assert_eq!(
        st.publication()
            .unwrap()
            .put_object_once(&pub_req, &mut std::io::empty())?,
        orig
    );
    let mut ch = pub_req.clone();
    ch.signature = ChunkId::from_bytes(b"other");
    assert!(
        matches!(meta.lookup_publication(&ch), Err(Error::Conflict(_)))
            && matches!(meta.reserve_publication(&ch), Err(Error::Conflict(_)))
    );
    assert!(be.history.load(Ordering::SeqCst) == 0 && be.inner.scan_outbox(None, 128)?.is_empty());
    drop(st);
    srv.shutdown()?;

    let (_d3, bbe, bsrv, bmeta) = observed(false);
    assert!(bmeta.decision_outbox().is_none() && bmeta.publication_metadata().is_none());
    assert!(
        matches!(bmeta.scan_outbox(None, 1), Err(Error::InvalidArgument(_)))
            && matches!(
                bmeta.lookup_publication(&pub_req),
                Err(Error::InvalidArgument(_))
            )
    );
    let bst = pool::storage::Storage::new(bmeta, blob);
    assert!(
        bst.publication().is_none()
            && matches!(bst.reconcile_outbox(1), Err(Error::InvalidArgument(_)))
            && bbe.history.load(Ordering::SeqCst) == 0
    );
    drop(bst);
    bsrv.shutdown()?;
    blob_srv.shutdown()
}
