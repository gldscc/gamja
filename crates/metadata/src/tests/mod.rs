use crate::{MetadataStore, error::*, format::*};
use contracts::*;
use kv::{Database, TableDefinition};
use model::*;

const CACHE: usize = 1024 * 1024;

fn request(dataset: u64, operation: u128, key: &str, expected_generation: u64) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(dataset),
        operation_id: OperationId(operation),
        key: key.to_owned(),
        expected_generation,
    }
}

fn receipt(request: &UploadRequest, content: &[u8]) -> PreparedReceipt {
    PreparedReceipt {
        dataset_id: request.dataset_id,
        operation_id: request.operation_id,
        content_hash: ChunkId::from_bytes(content),
        logical_bytes: content.len() as u64,
    }
}

#[test]
fn publishes_atomically_and_preserves_retry_identity_after_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata.redb");
    let upload = request(7, 11, "hello", 0);
    let prepared = receipt(&upload, b"one");
    let expected;
    {
        let store = MetadataStore::create(&path, CACHE)?;
        store.begin_upload(&upload)?;
        assert!(matches!(
            store.head(DatasetId(7), "hello"),
            Err(Error::NotFound)
        ));
        assert_eq!(
            store.decision(DatasetId(7), OperationId(11))?,
            OperationDecision::Pending(upload.clone())
        );
        expected = store.commit_upload(&upload, &prepared)?;
        assert_eq!(expected.generation, 1);
    }
    let store = MetadataStore::open(&path, CACHE)?;
    store.begin_upload(&upload)?;
    assert_eq!(store.commit_upload(&upload, &prepared)?, expected);
    assert_eq!(store.head(DatasetId(7), "hello")?, expected);
    assert_eq!(
        store.abort_upload(DatasetId(7), OperationId(11))?,
        OperationDecision::Committed(expected)
    );
    let mut other_request = upload.clone();
    other_request.expected_generation = 1;
    assert!(matches!(
        store.begin_upload(&other_request),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.commit_upload(&other_request, &prepared),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.commit_upload(&upload, &receipt(&upload, b"different")),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn checks_generation_and_keeps_conflicting_preparation_pending() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = MetadataStore::create(dir.path().join("db"), CACHE)?;
    let first = request(1, 1, "same", 0);
    let competing = request(1, 2, "same", 0);
    store.begin_upload(&first)?;
    store.begin_upload(&competing)?;
    let initial = store.commit_upload(&first, &receipt(&first, b"old"))?;
    assert!(matches!(
        store.commit_upload(&competing, &receipt(&competing, b"new")),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        store.decision(DatasetId(1), OperationId(2))?,
        OperationDecision::Pending(competing)
    );
    assert_eq!(store.head(DatasetId(1), "same")?, initial);
    let replacement = request(1, 3, "same", 1);
    store.begin_upload(&replacement)?;
    let changed = store.commit_upload(&replacement, &receipt(&replacement, b"new"))?;
    assert_eq!(changed.generation, 2);
    assert_eq!(store.head(DatasetId(1), "same")?, changed);
    assert_eq!(
        store.commit_upload(&first, &receipt(&first, b"old"))?,
        initial
    );
    assert_eq!(store.head(DatasetId(1), "same")?.generation, 2);
    Ok(())
}

#[test]
fn abort_is_durable_and_dataset_boundaries_are_independent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    let aborted = request(1, 1, "key", 0);
    {
        let store = MetadataStore::create(&path, CACHE)?;
        store.begin_upload(&aborted)?;
        assert_eq!(
            store.abort_upload(DatasetId(1), OperationId(1))?,
            OperationDecision::Aborted(aborted.clone())
        );
    }
    let store = MetadataStore::open(&path, CACHE)?;
    assert!(matches!(
        store.begin_upload(&aborted),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.commit_upload(&aborted, &receipt(&aborted, b"x")),
        Err(Error::Conflict(_))
    ));
    let other = request(2, 1, "key", 0);
    store.begin_upload(&other)?;
    store.commit_upload(&other, &receipt(&other, b"y"))?;
    assert!(matches!(
        store.head(DatasetId(1), "key"),
        Err(Error::NotFound)
    ));
    assert_eq!(store.head(DatasetId(2), "key")?.receipt.logical_bytes, 1);
    Ok(())
}

#[test]
fn scans_in_binary_order_with_exclusive_cursor_and_bounded_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = MetadataStore::create(dir.path().join("db"), CACHE)?;
    for (dataset, operation) in [(2, 0), (1, 256), (1, 255), (1, u128::MAX)] {
        store.begin_upload(&request(dataset, operation, "key", 0))?;
    }
    let first = store.scan_decisions(None, 2)?;
    assert_eq!(
        first,
        vec![
            OperationDecision::Pending(request(1, 255, "key", 0)),
            OperationDecision::Pending(request(1, 256, "key", 0))
        ]
    );
    assert_eq!(
        store.scan_decisions(Some((DatasetId(1), OperationId(256))), 2)?,
        vec![
            OperationDecision::Pending(request(1, u128::MAX, "key", 0)),
            OperationDecision::Pending(request(2, 0, "key", 0))
        ]
    );
    assert!(
        store
            .scan_decisions(Some((DatasetId(2), OperationId(0))), 1)?
            .is_empty()
    );
    assert!(matches!(
        store.scan_decisions(None, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.scan_decisions(None, MAX_DECISION_BATCH + 1),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn refuses_existing_missing_or_unknown_store() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    assert!(MetadataStore::open(&path, CACHE).is_err());
    assert!(!path.exists());
    assert!(MetadataStore::create(&path, 0).is_err());
    assert!(!path.exists());
    drop(MetadataStore::create(&path, CACHE)?);
    assert!(MetadataStore::create(&path, CACHE).is_err());
    assert_eq!(
        MetadataStore::open(&path, CACHE)?.schema_version()?,
        SCHEMA_VERSION
    );
    {
        let db = Database::builder()
            .set_cache_size(CACHE)
            .open(&path)
            .map_err(backend)?;
        let tx = db.begin_write().map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("schema_version", 1)
            .map_err(backend)?;
        tx.commit().map_err(unknown_commit)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn decoders_reject_truncation_oversize_unknown_states_and_trailing_bytes() {
    let record = OperationRecord::pending(request(1, 1, "key", 0)).encode();
    for size in 0..record.len() {
        assert!(matches!(
            OperationRecord::decode(&record[..size]),
            Err(Error::Corruption(_))
        ));
    }
    let mut trailing = record.clone();
    trailing.push(0);
    assert!(OperationRecord::decode(&trailing).is_err());
    let mut unknown = record.clone();
    unknown[1] = 255;
    assert!(OperationRecord::decode(&unknown).is_err());
    assert!(OperationRecord::decode(&vec![0; MAX_RECORD_BYTES + 1]).is_err());
    assert!(decode_operation(&record, DatasetId(2), OperationId(1)).is_err());
}

#[test]
fn rejects_missing_tables_and_wrong_table_types_as_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    {
        let db = Database::builder()
            .set_cache_size(CACHE)
            .create(&path)
            .map_err(backend)?;
        let tx = db.begin_write().map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("schema_version", SCHEMA_VERSION)
            .map_err(backend)?;
        tx.commit().map_err(unknown_commit)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    {
        let db = Database::builder()
            .set_cache_size(CACHE)
            .open(&path)
            .map_err(backend)?;
        let tx = db.begin_write().map_err(backend)?;
        let wrong: TableDefinition<u64, u64> = TableDefinition::new("operations");
        tx.open_table(wrong).map_err(backend)?;
        tx.open_table(OBJECTS).map_err(backend)?;
        tx.commit().map_err(unknown_commit)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn publication_mapping_replays_original_after_overwrite_unlink_and_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata");
    let publication = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "key".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"immutable input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"original attrs".to_vec(),
    };
    let original;
    {
        let store = MetadataStore::create(&path, CACHE)?;
        assert!(store.lookup_publication(&publication)?.is_none());
        let upload = store.reserve_publication(&publication)?;
        assert_eq!(store.reserve_publication(&publication)?, upload);
        assert!(matches!(
            store.decision(DatasetId(7), upload.operation_id)?,
            OperationDecision::Pending(_)
        ));
        let receipt = receipt(&upload, b"original");
        store.commit_publication(&publication, &upload, &receipt)?;
        original = store.lookup_publication(&publication)?.unwrap();
        assert_eq!(original.application_metadata, b"original attrs");
        store.delete_object(DatasetId(7), "key", ObjectCondition::Any)?;
        let replacement = request(7, 100, "key", 0);
        store.begin_upload(&replacement)?;
        store.commit_upload(&replacement, &self::receipt(&replacement, b"replacement"))?;
        assert_ne!(
            store.head(DatasetId(7), "key")?.receipt.content_hash,
            original.content_hash.unwrap()
        );
    }
    let store = MetadataStore::open(&path, CACHE)?;
    assert_eq!(
        store.lookup_publication(&publication)?,
        Some(original.clone())
    );
    for mutate in 0..4 {
        let mut changed = publication.clone();
        match mutate {
            0 => changed.key = "elsewhere".into(),
            1 => changed.signature = ChunkId::from_bytes(b"changed"),
            2 => changed.application_metadata.push(1),
            _ => changed.condition = ObjectCondition::Any,
        }
        assert!(matches!(
            store.lookup_publication(&changed),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            store.reserve_publication(&changed),
            Err(Error::Conflict(_))
        ));
    }
    Ok(())
}

#[test]
fn publication_schema_rejects_missing_and_unknown_feature() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata");
    drop(MetadataStore::create(&path, CACHE)?);
    {
        let database = Database::open(&path).map_err(backend)?;
        let tx = database.begin_write().map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .remove("object_publication_version")
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    {
        let database = Database::open(&path).map_err(backend)?;
        let tx = database.begin_write().map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("object_publication_version", 99)
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn corrupt_publication_record_fails_closed_before_allocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata");
    let store = MetadataStore::create(&path, CACHE)?;
    let publication = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "key".into(),
        request_id: ChunkId([5; 32]),
        signature: ChunkId([6; 32]),
        condition: ObjectCondition::Any,
        application_metadata: vec![],
    };
    let mut key = [0; 40];
    key[..8].copy_from_slice(&7u64.to_be_bytes());
    key[8..].copy_from_slice(&publication.request_id.0);
    let table = TableDefinition::<&[u8], &[u8]>::new("object_publications");
    for value in [vec![0; 48], vec![2; 49], vec![0; 70_000]] {
        {
            let tx = store.database.begin_write().map_err(backend)?;
            tx.open_table(table)
                .map_err(backend)?
                .insert(key.as_slice(), value.as_slice())
                .map_err(backend)?;
            tx.commit().map_err(backend)?;
        }
        assert!(matches!(
            store.lookup_publication(&publication),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

#[test]
fn terminal_outbox_is_atomic_bounded_acknowledged_and_retries_reenqueue() -> Result<()> {
    use crate::outbox::OUTBOX;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata");
    let store = MetadataStore::create(&path, CACHE)?;
    let target = request(7, 10_000, "target", 0);
    let prepared = receipt(&target, b"target");
    store.begin_upload(&target)?;
    // A complete valid bounded queue, filled in one reference transaction to keep the test cheap.
    {
        let tx = store.database.begin_write().map_err(backend)?;
        let mut operations = tx.open_table(OPERATIONS).map_err(backend)?;
        let mut queue = tx.open_table(OUTBOX).map_err(backend)?;
        for id in 1..=MAX_DECISION_OUTBOX {
            let mut record =
                OperationRecord::pending(request(7, id as u128, &format!("old/{id}"), 0));
            record.outcome = Outcome::Aborted;
            let key = operation_key(DatasetId(7), OperationId(id as u128));
            operations
                .insert(key.as_slice(), record.encode().as_slice())
                .map_err(backend)?;
            queue.insert(key.as_slice(), &[1][..]).map_err(backend)?;
        }
        drop(queue);
        drop(operations);
        tx.commit().map_err(backend)?;
    }
    assert!(matches!(
        store.begin_upload(&target),
        Err(Error::ResourceExhausted(_))
    ));
    let fresh = request(7, 20_000, "fresh", 0);
    assert!(matches!(
        store.begin_upload(&fresh),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.decision(fresh.dataset_id, fresh.operation_id),
        Err(Error::NotFound)
    ));
    let publication = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "publication".into(),
        request_id: ChunkId([9; 32]),
        signature: ChunkId([8; 32]),
        condition: ObjectCondition::Missing,
        application_metadata: vec![],
    };
    assert!(matches!(
        store.reserve_publication(&publication),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.commit_upload(&target, &prepared),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.abort_upload(target.dataset_id, target.operation_id),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        store.decision(target.dataset_id, target.operation_id)?,
        OperationDecision::Pending(target.clone())
    );
    assert!(matches!(
        store.head(target.dataset_id, &target.key),
        Err(Error::NotFound)
    ));
    let oldest = store.decision(DatasetId(7), OperationId(1))?;
    store.acknowledge(&oldest)?;
    store.acknowledge(&oldest)?;
    let committed = store.commit_upload(&target, &prepared)?;
    assert_eq!(store.commit_upload(&target, &prepared)?, committed);
    let decision = OperationDecision::Committed(committed.clone());
    let mut wrong = committed.clone();
    wrong.generation += 1;
    assert!(matches!(
        store.acknowledge(&OperationDecision::Committed(wrong)),
        Err(Error::Conflict(_))
    ));
    store.acknowledge(&decision)?;
    assert_eq!(store.commit_upload(&target, &prepared)?, committed);
    assert_eq!(
        store.abort_upload(target.dataset_id, target.operation_id)?,
        decision
    );
    assert!(store.scan_outbox(None, 0).is_err());
    assert!(store.scan_outbox(None, 129).is_err());
    let first = store.scan_outbox(None, 128)?;
    assert_eq!(first.len(), 128);
    let after = match first.last().unwrap() {
        OperationDecision::Aborted(request) => (request.dataset_id, request.operation_id),
        _ => panic!(),
    };
    let next = store.scan_outbox(Some(after), 1)?;
    assert_ne!(next.first(), first.last());
    drop(store);
    let store = MetadataStore::open(&path, CACHE)?;
    assert_eq!(
        store.scan_outbox(Some((DatasetId(7), OperationId(9999))), 128)?,
        vec![decision]
    );
    Ok(())
}

#[test]
fn abort_outbox_and_required_feature_survive_reopen_and_reject_corruption() -> Result<()> {
    use crate::outbox::OUTBOX;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata");
    let upload = request(9, 2, "aborted", 0);
    {
        let store = MetadataStore::create(&path, CACHE)?;
        store.begin_upload(&upload)?;
        assert!(store.scan_outbox(None, 128)?.is_empty());
        store.abort_upload(upload.dataset_id, upload.operation_id)?;
    }
    {
        let store = MetadataStore::open(&path, CACHE)?;
        assert_eq!(
            store.scan_outbox(None, 128)?,
            vec![OperationDecision::Aborted(upload.clone())]
        );
        store.acknowledge(&OperationDecision::Aborted(upload.clone()))?;
        assert!(store.scan_outbox(None, 128)?.is_empty());
        store.abort_upload(upload.dataset_id, upload.operation_id)?;
        assert_eq!(store.scan_outbox(None, 128)?.len(), 1);
        let tx = store.database.begin_write().map_err(backend)?;
        tx.open_table(OUTBOX)
            .map_err(backend)?
            .insert(
                operation_key(upload.dataset_id, upload.operation_id).as_slice(),
                &[2][..],
            )
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
        assert!(matches!(
            store.scan_outbox(None, 128),
            Err(Error::Corruption(_))
        ));
    }
    {
        let database = Database::open(&path).map_err(backend)?;
        let tx = database.begin_write().map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .remove("decision_outbox_version")
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
    }
    assert!(matches!(
        MetadataStore::open(&path, CACHE),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn describe_uses_the_current_namespace_record_for_identity_and_attributes_without_history_lookup()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = std::sync::Arc::new(MetadataStore::create(
        directory.path().join("describe"),
        CACHE,
    )?);
    let upload = request(7, 42, "source", 0);
    store.begin_upload(&upload)?;
    store.commit_object(
        &upload,
        &receipt(&upload, b"body"),
        ObjectCondition::Missing,
        b"selected attrs",
    )?;
    store.rename_object(DatasetId(7), "source", "renamed")?;
    let expected = store.head(DatasetId(7), "renamed")?;
    let tx = store.database.begin_write()?;
    tx.open_table(OPERATIONS)?
        .remove(operation_key(DatasetId(7), OperationId(42)).as_slice())?;
    tx.commit()?;
    assert!(matches!(
        store.object_metadata(DatasetId(7), OperationId(42)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        store.describe_object(DatasetId(7), "renamed")?,
        (expected, b"selected attrs".to_vec())
    );
    let tx = store.database.begin_write()?;
    let key = object_key(DatasetId(7), "renamed")?;
    let mut table = tx.open_table(OBJECTS)?;
    let mut record = OperationRecord::decode(table.get(key.as_slice())?.unwrap().value())?;
    record.request.key = "wrong namespace identity".into();
    table.insert(key.as_slice(), record.encode().as_slice())?;
    drop(table);
    tx.commit()?;
    assert!(matches!(
        store.describe_object(DatasetId(7), "renamed"),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn list_objects_at_isolates_snapshot_and_matches_pagination_and_metadata_semantics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw = std::sync::Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("pool.img"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    let store = MetadataStore::initialize(Database::raw(raw.clone(), b"metadata")?)?;

    let put = |dataset: u64, op: u128, key: &str, expected_gen: u64, body: &[u8], meta: &[u8]| {
        let upload = request(dataset, op, key, expected_gen);
        store.begin_upload(&upload)?;
        store.commit_object(&upload, &receipt(&upload, body), ObjectCondition::Any, meta)
    };

    put(7, 1, "a/1", 0, b"one", b"meta-a1")?;
    put(7, 2, "a/2", 0, b"two", b"meta-a2")?;
    put(7, 3, "a/3", 0, b"three", b"meta-a3")?;
    put(7, 4, "b/1", 0, b"b-one", b"meta-b1")?;
    put(8, 5, "a/1", 0, b"other-ds", b"meta-other")?;

    // Capture a snapshot before later inserts, overwrites, deletes, and renames.
    let before = raw.snapshot()?;

    put(7, 6, "a/1", 1, b"one-v2", b"meta-a1-v2")?;
    put(7, 7, "a/2.5", 0, b"mid", b"meta-mid")?;
    store.delete_object(DatasetId(7), "a/2", ObjectCondition::Any)?;
    store.rename_object(DatasetId(7), "a/3", "a/3-renamed")?;
    let after = raw.snapshot()?;

    // Snapshot isolation: `before` sees the original keys, generations, sizes, and metadata.
    let page1 = store.list_objects_at(&before, DatasetId(7), "a/", None, 2)?;
    assert_eq!(
        page1
            .objects
            .iter()
            .map(|o| (
                o.key.as_str(),
                o.generation,
                o.application_metadata.as_slice()
            ))
            .collect::<Vec<_>>(),
        vec![
            ("a/1", 1, b"meta-a1".as_slice()),
            ("a/2", 1, b"meta-a2".as_slice()),
        ]
    );
    assert_eq!(page1.next_cursor.as_deref(), Some("a/2"));

    let page2 =
        store.list_objects_at(&before, DatasetId(7), "a/", page1.next_cursor.as_deref(), 2)?;
    assert_eq!(
        page2
            .objects
            .iter()
            .map(|o| (
                o.key.as_str(),
                o.generation,
                o.application_metadata.as_slice()
            ))
            .collect::<Vec<_>>(),
        vec![("a/3", 1, b"meta-a3".as_slice())]
    );
    assert_eq!(page2.next_cursor, None);

    // Cursor before prefix starts at prefix; dataset boundary excludes dataset 8.
    let b_page = store.list_objects_at(&before, DatasetId(7), "b/", Some("a/9"), 10)?;
    assert_eq!(
        b_page
            .objects
            .iter()
            .map(|o| (o.key.as_str(), o.application_metadata.as_slice()))
            .collect::<Vec<_>>(),
        vec![("b/1", b"meta-b1".as_slice())]
    );
    assert_eq!(b_page.next_cursor, None);

    // Newer snapshot sees the updated generation/metadata, inserted key, deletion, and rename.
    let updated = store.list_objects_at(&after, DatasetId(7), "a/", None, 10)?;
    assert_eq!(
        updated
            .objects
            .iter()
            .map(|o| (
                o.key.as_str(),
                o.generation,
                o.application_metadata.as_slice()
            ))
            .collect::<Vec<_>>(),
        vec![
            ("a/1", 2, b"meta-a1-v2".as_slice()),
            ("a/2.5", 1, b"meta-mid".as_slice()),
            ("a/3-renamed", 1, b"meta-a3".as_slice()),
        ]
    );
    assert_eq!(updated.next_cursor, None);

    // Invalid bounds match `list_objects`.
    assert!(matches!(
        store.list_objects_at(&before, DatasetId(7), "", None, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.list_objects_at(&before, DatasetId(7), "", None, MAX_OBJECT_BATCH + 1),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.list_objects_at(&before, DatasetId(7), "", Some(""), 1),
        Err(Error::InvalidArgument(_))
    ));

    // Rejects snapshot belonging to another Store.
    let other_raw = std::sync::Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("other.img"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    let foreign = other_raw.snapshot()?;
    assert!(matches!(
        store.list_objects_at(&foreign, DatasetId(7), "", None, 1),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
