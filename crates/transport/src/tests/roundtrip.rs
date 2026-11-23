use super::*;
use model::Error;

#[test]
fn independent_metadata_and_blob_servers_complete_durable_storage_flow() -> Result<()> {
    let (_meta_parent, meta_backend, meta_server, metadata) = metadata_server();
    let (_blob_parent, _blob_backend, blob_server, blob) = blob_server();
    let operation = metadata.allocate_operation(DatasetId(7))?;
    let request = request(operation, "a");
    metadata.begin_upload(&request)?;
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
    meta_server.shutdown()?;
    blob_server.shutdown()?;
    Ok(())
}

#[test]
fn missing_conflict_and_batch_errors_preserve_domain_variants() -> Result<()> {
    let (_parent, _backend, server, client) = metadata_server();
    assert!(matches!(
        client.head(DatasetId(7), "missing"),
        Err(Error::NotFound)
    ));
    let r = request(OperationId(1), "file");
    client.begin_upload(&r)?;
    let mut changed = r.clone();
    changed.key = "other".into();
    assert!(matches!(
        client.begin_upload(&changed),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        client.scan_decisions(None, 129),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        client.list_objects(DatasetId(7), "", None, 0),
        Err(Error::InvalidArgument(_))
    ));
    server.shutdown()?;
    Ok(())
}

#[test]
fn a_lost_commit_reply_can_be_resolved_or_retried_by_operation_id() -> Result<()> {
    let (_parent, _backend, server, client) = metadata_server();
    let r = request(OperationId(1), "file");
    client.begin_upload(&r)?;
    let receipt = PreparedReceipt {
        dataset_id: DatasetId(7),
        operation_id: OperationId(1),
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let mut e = Encoder::request(wire::COMMIT);
    e.request_value(&r)?;
    e.receipt(&receipt);
    lost_reply(server.address(), "/v1/metadata", &e.finish()?)?;
    let object = client.commit_upload(&r, &receipt)?;
    assert_eq!(object.generation, 1);
    assert_eq!(client.commit_upload(&r, &receipt)?, object);
    assert!(matches!(
        client.decision(DatasetId(7), OperationId(1))?,
        OperationDecision::Committed(_)
    ));
    server.shutdown()?;
    Ok(())
}

#[test]
fn atomic_application_metadata_and_opaque_cas_conditions_roundtrip() -> Result<()> {
    let (_parent, _backend, server, client) = metadata_server();
    let r = request(OperationId(17), "attrs");
    client.begin_upload(&r)?;
    let receipt = PreparedReceipt {
        dataset_id: r.dataset_id,
        operation_id: r.operation_id,
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let attrs = vec![13u8; wire::MAX_METADATA];
    let object = client.commit_object(&r, &receipt, model::ObjectCondition::Missing, &attrs)?;
    assert_eq!(client.object_metadata(r.dataset_id, r.operation_id)?, attrs);
    assert!(matches!(
        client.commit_object(
            &r,
            &receipt,
            model::ObjectCondition::Missing,
            &vec![0; wire::MAX_METADATA + 1]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        client.delete_object(
            r.dataset_id,
            &r.key,
            model::ObjectCondition::Version(model::ObjectVersion([0; 32]))
        ),
        Err(Error::Conflict(_))
    ));
    let version = model::ObjectInfo::from_blob(object, attrs)?.version;
    client.delete_object(
        r.dataset_id,
        &r.key,
        model::ObjectCondition::Version(version),
    )?;
    assert!(matches!(
        client.head(r.dataset_id, &r.key),
        Err(Error::NotFound)
    ));
    server.shutdown()?;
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
    let owner = pool.block_owner(access.shard, pool::block::JournalChoice::Direct)?;
    owner.create_volume(access.volume, access.owner_epoch, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((owner, pool));
    Pool::bind_shared_approval(&paths, limits.clone())?;
    let runtime = Runtime::open(&paths, limits.clone())?;

    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(8);
            while !runtime.is_closed_and_idle()? {
                assert!(
                    Instant::now() < deadline,
                    "shared Block worker did not quiesce"
                );
                runtime.dispatch(Duration::from_millis(20))?;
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
