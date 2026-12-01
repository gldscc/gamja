use super::*;
use model::{Error, ObjectCondition};

fn rcpt(op: OperationId) -> PreparedReceipt {
    PreparedReceipt {
        dataset_id: DatasetId(7),
        operation_id: op,
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    }
}

#[test]
fn independent_metadata_and_blob_servers_complete_durable_storage_flow() -> Result<()> {
    let (_mp, meta_be, meta_srv, meta) = metadata_server();
    let (_bp, _bb, blob_srv, blob) = blob_server();
    let ds = DatasetId(7);

    assert!(matches!(meta.head(ds, "missing"), Err(Error::NotFound)));
    assert!(matches!(
        meta.scan_decisions(None, 129),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        meta.list_objects(ds, "", None, 0),
        Err(Error::InvalidArgument(_))
    ));

    // Upload, conflict, commit, range read, rename, list, delete, abort.
    let op = meta.allocate_operation(ds)?;
    let req = request(op, "a");
    meta.begin_upload(&req)?;
    let mut changed = req.clone();
    changed.key = "other".into();
    assert!(matches!(
        meta.begin_upload(&changed),
        Err(Error::Conflict(_))
    ));
    let payload = vec![42u8; 1024 * 1024 + 17];
    let r = blob.prepare(ds, op, &mut &payload[..])?;
    let obj = meta.commit_upload(&req, &r)?;
    blob.apply_decision(&OperationDecision::Committed(obj.clone()))?;
    assert_eq!(meta.head(ds, "a")?, obj);
    let mut out = Vec::new();
    blob.read_range(&r, 65530, 29, &mut out)?;
    assert_eq!(out, vec![42; 29]);
    assert_eq!(meta.scan_decisions(None, 128)?.len(), 1);
    meta.rename_object(ds, "a", "b")?;
    assert!(matches!(meta.head(ds, "a"), Err(Error::NotFound)));
    assert_eq!(meta.list_objects(ds, "", None, 128)?.objects[0].key, "b");
    meta.delete_object(ds, "b", ObjectCondition::Any)?;
    assert!(meta.list_objects(ds, "", None, 128)?.objects.is_empty());
    assert!(matches!(
        meta_be.decision(ds, op)?,
        OperationDecision::Committed(_)
    ));

    let ab = meta.allocate_operation(ds)?;
    meta.begin_upload(&request(ab, "abort"))?;
    blob.apply_decision(&meta.abort_upload(ds, ab)?)?;
    assert!(matches!(
        blob.prepare(ds, ab, &mut &b"data"[..]),
        Err(Error::Conflict(_))
    ));

    // Lost commit reply retries idempotently.
    let rop = meta.allocate_operation(ds)?;
    let rreq = request(rop, "lost-commit");
    meta.begin_upload(&rreq)?;
    let rr = rcpt(rop);
    let mut e = Encoder::request(wire::COMMIT);
    e.request_value(&rreq)?;
    e.receipt(&rr);
    lost_reply(meta_srv.address(), "/v1/metadata", &e.finish()?)?;
    let c = meta.commit_upload(&rreq, &rr)?;
    assert_eq!(meta.commit_upload(&rreq, &rr)?, c);
    assert!(matches!(
        meta.decision(ds, rop)?,
        OperationDecision::Committed(_)
    ));

    // App metadata bounds & CAS version conditions.
    let cop = meta.allocate_operation(ds)?;
    let creq = request(cop, "attrs");
    meta.begin_upload(&creq)?;
    let cr = rcpt(cop);
    let attrs = vec![13u8; wire::MAX_METADATA];
    let cobj = meta.commit_object(&creq, &cr, ObjectCondition::Missing, &attrs)?;
    assert_eq!(meta.object_metadata(ds, cop)?, attrs);
    assert!(matches!(
        meta.commit_object(
            &creq,
            &cr,
            ObjectCondition::Missing,
            &vec![0; wire::MAX_METADATA + 1]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        meta.delete_object(
            ds,
            &creq.key,
            ObjectCondition::Version(model::ObjectVersion([0; 32]))
        ),
        Err(Error::Conflict(_))
    ));
    let ver = model::ObjectInfo::from_blob(cobj, attrs)?.version;
    meta.delete_object(ds, &creq.key, ObjectCondition::Version(ver))?;
    assert!(matches!(meta.head(ds, &creq.key), Err(Error::NotFound)));

    meta_srv.shutdown()?;
    blob_srv.shutdown()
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
    let rt = Runtime::open(&paths, limits.clone())?;

    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| -> Result<()> {
            let dl = Instant::now() + Duration::from_secs(8);
            while !rt.is_closed_and_idle()? {
                assert!(Instant::now() < dl);
                rt.dispatch_batch(Duration::from_millis(20))?;
            }
            Ok(())
        });
        let res = (|| -> Result<()> {
            let mut cfg = config();
            cfg.node_credits = Some(contracts::admission::Credits::new(
                cfg.max_workers,
                limits.memory_bytes,
                limits.max_transfer_bytes,
                [true, false, false],
            )?);
            let srv = start_block(
                cfg,
                Arc::new(rt.block_owner(access.shard)),
                access.attachment.writer,
            )?;
            let cli = BlockClient::with_config(ClientConfig::new(srv.address(), TOKEN))?;
            cli.write_and_flush(access, 0, &[9; 2 * SECTOR_BYTES])?;
            cli.discard(access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
            cli.flush(access)?;
            let mut data = [0; 2 * SECTOR_BYTES];
            cli.read(access, 0, &mut data)?;
            assert_eq!(
                (&data[..SECTOR_BYTES], &data[SECTOR_BYTES..]),
                (&[9; SECTOR_BYTES][..], &[0; SECTOR_BYTES][..])
            );
            srv.shutdown()
        })();
        rt.close_admission()?;
        worker.join().unwrap()?;
        res
    })?;
    drop(rt);
    let rt = Runtime::open(&paths, limits)?;
    let mut data = [0; 2 * SECTOR_BYTES];
    rt.block_owner(access.shard).read(access, 0, &mut data)?;
    assert_eq!(
        (&data[..SECTOR_BYTES], &data[SECTOR_BYTES..]),
        (&[9; SECTOR_BYTES][..], &[0; SECTOR_BYTES][..])
    );
    assert_eq!(rt.checkpoint(2)?, 2);
    Ok(())
}
