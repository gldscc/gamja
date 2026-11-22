use filesystem::{
    BLOCK_BYTES,
    model::{Kind, SetAttributes},
};
use model::{DatasetId, Error, ObjectCondition, ObjectReference, Result};
use pool::Pool;
use volume::Limits;

#[test]
fn files_replay_reuses_a_checkpointed_direct_s3_locator() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool.img");
    let paths = std::slice::from_ref(&path);
    let limits = Limits::default();
    let dataset = DatasetId(7);
    let body = [23; BLOCK_BYTES];
    let file_error = |error| Error::Backend(Box::new(error));

    let mut pool = Pool::create_image(&path, 256 << 20, limits.clone())?;
    pool.enable_object_journal()?;
    let files = pool.filesystem(dataset, true)?;
    let inode = files
        .create_node(1, "existing", Kind::File, &SetAttributes::default(), None)
        .map_err(file_error)?;
    files
        .setattr(
            inode,
            &SetAttributes {
                size: Some(BLOCK_BYTES as u64),
                ..Default::default()
            },
        )
        .map_err(file_error)?;
    let change = files.getattr(inode).map_err(file_error)?.change;
    let s3 = pool.user_objects().put_object_bytes(
        dataset,
        "existing-content",
        &body,
        ObjectCondition::Missing,
        &[],
    )?;
    assert_eq!(pool.checkpoint_object_journal()?, 1);
    let ObjectReference::Blob(s3_receipt) = &s3.reference else {
        panic!("expected an ordinary S3 Blob receipt");
    };
    let blob = pool.blob();
    let mut s3_manifest = blob.manifest(s3_receipt)?;
    let s3_chunk = s3_manifest.next_chunk()?.unwrap();
    let s3_address = s3_manifest.locator(s3_chunk.handle)?.address;
    assert_eq!(s3_chunk.logical_bytes as usize, BLOCK_BYTES);
    assert!(s3_manifest.next_chunk()?.is_none());
    assert!((2..=3).contains(&(u32::MAX - s3_address.device)));
    drop((s3_manifest, blob, files, pool));

    Pool::provision_files_journal(paths, limits.clone(), dataset)?;
    Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &body)?;
    // The next offline approval must also register S3 before replaying the previous write.
    Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &body)?;
    let pool = Pool::open(paths, limits)?;
    let files = pool.filesystem(dataset, false)?;
    assert_eq!(files.getattr(inode).map_err(file_error)?.change, change + 2);
    let mut output = [0; BLOCK_BYTES];
    assert_eq!(
        files.read(inode, 0, &mut output).map_err(file_error)?,
        BLOCK_BYTES
    );
    assert_eq!(output, body);

    let snapshot = pool.raw_store().snapshot()?;
    let mut receipt = None;
    pool::roots::visit_live_receipts(&snapshot, &mut |root| {
        if root.receipt.dataset_id == dataset
            && root.receipt.content_hash == s3_receipt.content_hash
            && root.receipt.operation_id != s3_receipt.operation_id
        {
            assert!(receipt.replace(root.receipt).is_none());
        }
        Ok(())
    })?;
    drop(snapshot);
    let blob = pool.blob();
    let mut files_manifest = blob.manifest(&receipt.unwrap())?;
    let chunk = files_manifest.next_chunk()?.unwrap();
    assert_eq!(chunk.handle, s3_chunk.handle);
    assert_eq!(files_manifest.locator(chunk.handle)?.address, s3_address);
    assert!(files_manifest.next_chunk()?.is_none());
    assert_eq!(
        pool.user_objects()
            .head_object(dataset, "existing-content")?,
        s3
    );
    Ok(())
}

#[test]
fn direct_s3_and_files_share_a_checkpoint_and_recover_from_a_failed_cut() -> Result<()> {
    use volume::{
        Store,
        device::{FaultAction, FaultInjection, Group},
    };

    #[derive(Clone, Copy)]
    enum Failure {
        BeforePublication,
        AfterWitness,
    }

    fn cuts(store: &Store) -> Result<[u64; 3]> {
        let snapshot = store.snapshot()?;
        let mut sequences = [0; 3];
        for (sequence, shard) in sequences.iter_mut().zip([2u16, 3, 5]) {
            let mut key = *b"\x80volume/shard-cut/\x00\x00";
            key[18..].copy_from_slice(&shard.to_be_bytes());
            let value = snapshot.get(&key)?.expect("journal checkpoint cursor");
            assert!(matches!(value.len(), 32 | 40));
            *sequence = u64::from_be_bytes(value[16..24].try_into().unwrap());
        }
        Ok(sequences)
    }

    let dataset = DatasetId(7);
    let mut counts = Vec::new();
    let mut final_witness = None;
    for (join, failure) in [
        (false, None),
        (true, None),
        (true, Some(Failure::BeforePublication)),
        (true, Some(Failure::AfterWitness)),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool.img");
        let paths = std::slice::from_ref(&path);
        let limits = Limits::default();
        let file_error = |error| Error::Backend(Box::new(error));
        let mut pool = Pool::create_image(&path, 256 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &[3; BLOCK_BYTES])?;
        let pool = Pool::open(paths, limits.clone())?;
        pool.set_files_journal_waker(|| {})?;
        let files = pool.filesystem(dataset, false)?;
        let attrs = files.getattr(inode).map_err(file_error)?;
        let data = [11; BLOCK_BYTES];
        let s3 = pool.user_objects().put_object_bytes(
            dataset,
            "object",
            &data,
            ObjectCondition::Missing,
            &[],
        )?;
        assert_eq!(
            files
                .write_journal_checked(inode, attrs.generation, attrs.change, 0, &data)
                .map_err(file_error)?,
            Some(BLOCK_BYTES)
        );
        let store = pool.raw_store();
        let before = store.generation()?;
        let before_cuts = cuts(&store)?;
        // Enable the same fault-injection I/O path for event calibration and failures.
        let fault = match failure {
            None => FaultInjection {
                event: usize::MAX,
                action: FaultAction::FailBefore,
            },
            Some(Failure::BeforePublication) => FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            },
            Some(Failure::AfterWitness) => FaultInjection {
                event: final_witness.unwrap(),
                action: FaultAction::FailAfter,
            },
        };
        {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(fault))?;
            tx.abort()?;
        }
        let before_io = store.telemetry().commit.io;
        if let Some(failure) = failure {
            let result = pool
                .checkpoint_files_journal_with_objects(pool::ObjectCheckpointSelection::WholeBatch);
            assert!(result.is_err());
            if matches!(failure, Failure::AfterWitness) {
                assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
            }
            assert!(store.is_fenced());
        } else {
            if join {
                pool.checkpoint_files_journal_with_objects(
                    pool::ObjectCheckpointSelection::WholeBatch,
                )?;
                assert_eq!(pool.checkpoint_object_journal()?, 0);
            } else {
                pool.checkpoint_files_journal()?;
                assert_eq!(pool.checkpoint_object_journal()?, 1);
            }
            assert!(!pool.files_checkpoint_ready()?);
            assert_eq!(store.generation()? - before, if join { 1 } else { 2 });
            let io = store.telemetry().commit.io;
            counts.push(io.flush_calls - before_io.flush_calls);
            if join {
                let events = (io.write_calls - before_io.write_calls)
                    + (io.flush_calls - before_io.flush_calls);
                assert!(events > 1);
                final_witness = Some(usize::try_from(events).unwrap());
            }
        }
        drop((store, files, pool));
        if let Some(failure) = failure {
            // Check the raw root before Pool startup has a chance to replay either journal.
            let raw = Store::new(Group::open(paths)?, limits.clone())?;
            let actual = cuts(&raw)?;
            match failure {
                Failure::BeforePublication => {
                    assert_eq!(raw.generation()?, before);
                    assert_eq!(actual, before_cuts);
                }
                Failure::AfterWitness => {
                    assert_eq!(raw.generation()?, before + 1);
                    assert_eq!(actual[2], before_cuts[2] + 1);
                    assert!(matches!(
                        [actual[0] - before_cuts[0], actual[1] - before_cuts[1]],
                        [0, 1] | [1, 0]
                    ));
                }
            }
        }
        let pool = Pool::open(paths, limits)?;
        if let Some(failure) = failure {
            let replay = if matches!(failure, Failure::BeforePublication) {
                2
            } else {
                1
            };
            assert_eq!(pool.raw_store().generation()?, before + replay);
        }
        let files = pool.filesystem(dataset, false)?;
        let mut bytes = [0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, 0, &mut bytes).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(bytes, data);
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            attrs.change + 1
        );
        assert_eq!(pool.user_objects().head_object(dataset, "object")?, s3);
        let mut object = Vec::new();
        pool.user_objects()
            .get_range(&s3, 0, BLOCK_BYTES as u64, &mut object)?;
        assert_eq!(object, data);
    }
    assert!(counts[1] < counts[0]);
    println!("separate_flushes={} joint_flushes={}", counts[0], counts[1]);
    Ok(())
}
