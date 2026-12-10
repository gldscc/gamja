use super::{create_store, open_store, rcpt, req};
use contracts::*;
use model::*;

fn pub_request(
    ds: u64,
    key: &str,
    req_tag: &[u8],
    condition: ObjectCondition,
) -> PublicationRequest {
    PublicationRequest {
        dataset_id: DatasetId(ds),
        key: key.into(),
        request_id: ChunkId::from_bytes(req_tag),
        signature: ChunkId::from_bytes(b"pub-rejection-sig"),
        condition,
        application_metadata: b"pub-meta".to_vec(),
    }
}

#[test]
fn commit_publication_definitively_aborts_stale_pending_and_enqueues_outbox() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pub-rejection.img");

    let (gen_req, gen_upload, missing_req, missing_upload, ver_req, ver_upload) = {
        let store = create_store(&path)?;

        // 1. ObjectCondition::Any with competing write advancing namespace generation.
        let gen_req = pub_request(7, "stale/gen", b"req-stale-gen", ObjectCondition::Any);
        let gen_upload = store.reserve_publication(&gen_req)?;
        let competing = req(7, 900, &gen_req.key, 0);
        store.begin_upload(&competing)?;
        let competing_obj = store
            .commit_upload(&competing, &rcpt(&competing, b"winner"))?
            .object;
        store
            .decision_outbox()
            .acknowledge(&OperationDecision::Committed(competing_obj))?;

        let err = store
            .commit_publication(&gen_req, &gen_upload, &rcpt(&gen_upload, b"stale"))
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(
            store.decision(gen_req.dataset_id, gen_upload.operation_id)?,
            OperationDecision::Aborted(gen_upload.clone())
        );
        assert!(matches!(
            store.lookup_publication(&gen_req),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            store.reserve_publication(&gen_req),
            Err(Error::Conflict(_))
        ));

        // 2. ObjectCondition::Missing violated by competing create.
        let missing_req = pub_request(
            7,
            "stale/missing",
            b"req-stale-missing",
            ObjectCondition::Missing,
        );
        let missing_upload = store.reserve_publication(&missing_req)?;
        let competing_missing = req(7, 901, &missing_req.key, 0);
        store.begin_upload(&competing_missing)?;
        let competing_missing_obj = store
            .commit_upload(&competing_missing, &rcpt(&competing_missing, b"created"))?
            .object;
        store
            .decision_outbox()
            .acknowledge(&OperationDecision::Committed(competing_missing_obj))?;

        let err = store
            .commit_publication(
                &missing_req,
                &missing_upload,
                &rcpt(&missing_upload, b"stale-missing"),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(
            store.decision(missing_req.dataset_id, missing_upload.operation_id)?,
            OperationDecision::Aborted(missing_upload.clone())
        );

        // 3. ObjectCondition::Version violated by competing replacement.
        let base_req = req(7, 902, "stale/version", 0);
        store.begin_upload(&base_req)?;
        let base_obj = store
            .commit_upload(&base_req, &rcpt(&base_req, b"v1"))?
            .object;
        let base_version = ObjectInfo::from_blob(base_obj.clone(), Vec::new())?.version;
        store
            .decision_outbox()
            .acknowledge(&OperationDecision::Committed(base_obj))?;

        let ver_req = pub_request(
            7,
            "stale/version",
            b"req-stale-version",
            ObjectCondition::Version(base_version),
        );
        let ver_upload = store.reserve_publication(&ver_req)?;
        let newer = req(7, 903, &ver_req.key, 1);
        store.begin_upload(&newer)?;
        let newer_obj = store.commit_upload(&newer, &rcpt(&newer, b"v2"))?.object;
        store
            .decision_outbox()
            .acknowledge(&OperationDecision::Committed(newer_obj))?;

        let err = store
            .commit_publication(&ver_req, &ver_upload, &rcpt(&ver_upload, b"v3-stale"))
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(
            store.decision(ver_req.dataset_id, ver_upload.operation_id)?,
            OperationDecision::Aborted(ver_upload.clone())
        );

        let queued = store.decision_outbox().scan_outbox(None, 16)?;
        assert_eq!(
            queued,
            vec![
                OperationDecision::Aborted(gen_upload.clone()),
                OperationDecision::Aborted(missing_upload.clone()),
                OperationDecision::Aborted(ver_upload.clone()),
            ]
        );

        (
            gen_req,
            gen_upload,
            missing_req,
            missing_upload,
            ver_req,
            ver_upload,
        )
    };

    // Terminal ABORTED decisions and outbox entries must survive store reopen.
    let reopened = open_store(&path)?;
    assert_eq!(
        reopened.decision(gen_req.dataset_id, gen_upload.operation_id)?,
        OperationDecision::Aborted(gen_upload.clone())
    );
    assert_eq!(
        reopened.decision(missing_req.dataset_id, missing_upload.operation_id)?,
        OperationDecision::Aborted(missing_upload.clone())
    );
    assert_eq!(
        reopened.decision(ver_req.dataset_id, ver_upload.operation_id)?,
        OperationDecision::Aborted(ver_upload.clone())
    );
    assert_eq!(
        reopened.decision_outbox().scan_outbox(None, 16)?,
        vec![
            OperationDecision::Aborted(gen_upload),
            OperationDecision::Aborted(missing_upload),
            OperationDecision::Aborted(ver_upload),
        ]
    );
    Ok(())
}

#[test]
fn commit_object_keeps_pending_on_precondition_conflict() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("commit-object-keep-pending.img");
    let store = create_store(&path)?;

    let first = req(7, 1, "shared/key", 0);
    let second = req(7, 2, "shared/key", 0);
    store.begin_upload(&first)?;
    store.begin_upload(&second)?;
    store.commit_object(&first, &rcpt(&first, b"first"), ObjectCondition::Any, b"m1")?;

    let err = store
        .commit_object(
            &second,
            &rcpt(&second, b"second"),
            ObjectCondition::Missing,
            b"m2",
        )
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));
    assert_eq!(
        store.decision(DatasetId(7), OperationId(2))?,
        OperationDecision::Pending(second)
    );
    Ok(())
}
