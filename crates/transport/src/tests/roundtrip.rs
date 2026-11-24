use super::*;
use model::Error;

#[test]
fn independent_metadata_and_blob_servers_complete_durable_storage_flow() -> Result<()> {
    let (_meta_parent, meta_backend, meta_server, metadata) = metadata_server();
    let (_blob_parent, _blob_backend, blob_server, blob) = blob_server();

    // Missing/conflict/invalid-batch errors preserve domain variants.
    assert!(matches!(
        metadata.head(DatasetId(7), "missing"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        metadata.scan_decisions(None, 129),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        metadata.list_objects(DatasetId(7), "", None, 0),
        Err(Error::InvalidArgument(_))
    ));

    // Full upload, commit, apply, range read, rename, list, delete, and abort flow.
    let operation = metadata.allocate_operation(DatasetId(7))?;
    let request = request(operation, "a");
    metadata.begin_upload(&request)?;
    let mut changed = request.clone();
    changed.key = "other".into();
    assert!(matches!(
        metadata.begin_upload(&changed),
        Err(Error::Conflict(_))
    ));
    let payload = vec![42u8; 1024 * 1024 + 17];
    let receipt = blob.prepare(DatasetId(7), operation, &mut &payload[..])?;
    let object = metadata.commit_upload(&request, &receipt)?;
    blob.apply_decision(&OperationDecision::Committed(object.clone()))?;
    assert_eq!(metadata.head(DatasetId(7), "a")?, object);
    let mut output = Vec::new();
    blob.read_range(&receipt, 65530, 29, &mut output)?;
    assert_eq!(output, vec![42; 29]);
    assert_eq!(metadata.scan_decisions(None, 128)?.len(), 1);
    metadata.rename_object(DatasetId(7), "a", "b")?;
    assert!(matches!(
        metadata.head(DatasetId(7), "a"),
        Err(Error::NotFound)
    ));
    let page = metadata.list_objects(DatasetId(7), "", None, 128)?;
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, "b");
    metadata.delete_object(DatasetId(7), "b", model::ObjectCondition::Any)?;
    assert!(
        metadata
            .list_objects(DatasetId(7), "", None, 128)?
            .objects
            .is_empty()
    );
    assert!(matches!(
        meta_backend.decision(DatasetId(7), operation)?,
        OperationDecision::Committed(_)
    ));

    let aborted = metadata.allocate_operation(DatasetId(7))?;
    metadata.begin_upload(&super::request(aborted, "abort"))?;
    let decision = metadata.abort_upload(DatasetId(7), aborted)?;
    blob.apply_decision(&decision)?;
    assert!(matches!(
        blob.prepare(DatasetId(7), aborted, &mut &b"data"[..]),
        Err(Error::Conflict(_))
    ));

    // Lost commit reply resolves / retries idempotently by operation id.
    let retry_op = metadata.allocate_operation(DatasetId(7))?;
    let retry_req = super::request(retry_op, "lost-commit");
    metadata.begin_upload(&retry_req)?;
    let retry_receipt = PreparedReceipt {
        dataset_id: DatasetId(7),
        operation_id: retry_op,
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let mut e = Encoder::request(wire::COMMIT);
    e.request_value(&retry_req)?;
    e.receipt(&retry_receipt);
    lost_reply(meta_server.address(), "/v1/metadata", &e.finish()?)?;
    let committed = metadata.commit_upload(&retry_req, &retry_receipt)?;
    assert_eq!(
        metadata.commit_upload(&retry_req, &retry_receipt)?,
        committed
    );
    assert!(matches!(
        metadata.decision(DatasetId(7), retry_op)?,
        OperationDecision::Committed(_)
    ));

    // Atomic application metadata bounds and opaque CAS version conditions.
    let cas_op = metadata.allocate_operation(DatasetId(7))?;
    let cas_req = super::request(cas_op, "attrs");
    metadata.begin_upload(&cas_req)?;
    let cas_receipt = PreparedReceipt {
        dataset_id: cas_req.dataset_id,
        operation_id: cas_req.operation_id,
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let attrs = vec![13u8; wire::MAX_METADATA];
    let cas_obj = metadata.commit_object(
        &cas_req,
        &cas_receipt,
        model::ObjectCondition::Missing,
        &attrs,
    )?;
    assert_eq!(
        metadata.object_metadata(cas_req.dataset_id, cas_req.operation_id)?,
        attrs
    );
    assert!(matches!(
        metadata.commit_object(
            &cas_req,
            &cas_receipt,
            model::ObjectCondition::Missing,
            &vec![0; wire::MAX_METADATA + 1]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        metadata.delete_object(
            cas_req.dataset_id,
            &cas_req.key,
            model::ObjectCondition::Version(model::ObjectVersion([0; 32]))
        ),
        Err(Error::Conflict(_))
    ));
    let version = model::ObjectInfo::from_blob(cas_obj, attrs)?.version;
    metadata.delete_object(
        cas_req.dataset_id,
        &cas_req.key,
        model::ObjectCondition::Version(version),
    )?;
    assert!(matches!(
        metadata.head(cas_req.dataset_id, &cas_req.key),
        Err(Error::NotFound)
    ));

    meta_server.shutdown()?;
    blob_server.shutdown()?;
    Ok(())
}

#[test]
fn block_rpc_reads_shared_approval_writes_after_restart() -> Result<()> {
    use crate::{BlockClient, start_block};
    use contracts::{
        block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use pool::{Pool, approval::Runtime};
    use std::{thread, time::Instant};

    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool.img")];
    let limits = volume::Limits::default();
    let pool = Pool::create_image(&paths[0], 128 << 20, limits.clone())?;
    let access = Access {
        shard: ShardId(8),
        volume: VolumeId([5; 16]),
        owner_epoch: OwnerEpoch(2),
        attachment: Attachment {
            generation: 3,
            writer: [7; 16],
        },
    };
    let owner = pool.block_owner(access.shard);
    owner.create_volume(access.volume, access.owner_epoch, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((owner, pool));
    let runtime = Runtime::open(&paths, limits.clone())?;

    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(8);
            while !runtime.is_closed_and_idle()? {
                assert!(
                    Instant::now() < deadline,
                    "shared Block worker did not quiesce"
                );
                runtime.dispatch_batch(Duration::from_millis(20))?;
            }
            Ok(())
        });
        let result = (|| -> Result<()> {
            let mut config = config();
            config.node_credits = Some(contracts::admission::Credits::new(
                config.max_workers,
                limits.memory_bytes,
                limits.max_transfer_bytes,
                [true, false, false],
            )?);
            let server = start_block(
                config,
                Arc::new(runtime.block_owner(access.shard)),
                access.attachment.writer,
            )?;
            let client = BlockClient::with_config(ClientConfig::new(server.address(), TOKEN))?;
            client.write_and_flush(access, 0, &[9; 2 * SECTOR_BYTES])?;
            client.discard(access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
            client.flush(access)?;
            let mut data = [0; 2 * SECTOR_BYTES];
            client.read(access, 0, &mut data)?;
            assert_eq!(data[..SECTOR_BYTES], [9; SECTOR_BYTES]);
            assert_eq!(data[SECTOR_BYTES..], [0; SECTOR_BYTES]);
            server.shutdown()
        })();
        runtime.close_admission()?;
        worker.join().expect("Block worker panicked")?;
        result
    })?;
    // Reopen directly to exercise durable approval replay, before any checkpoint.
    drop(runtime);
    let runtime = Runtime::open(&paths, limits)?;
    let mut data = [0; 2 * SECTOR_BYTES];
    runtime
        .block_owner(access.shard)
        .read(access, 0, &mut data)?;
    assert_eq!(data[..SECTOR_BYTES], [9; SECTOR_BYTES]);
    assert_eq!(data[SECTOR_BYTES..], [0; SECTOR_BYTES]);
    assert_eq!(runtime.checkpoint(2)?, 2);
    Ok(())
}
