#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use contracts::block::BlockOwner;
use contracts::{
    block::Attachment,
    routing::{OwnerEpoch, ShardId},
};
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};
use volume::{
    Limits,
    device::Group,
    journal::{
        Shard,
        approval::{ApprovalJournal, BatchOutcomes, BatchRecord, Executor, Receipt, Work},
    },
};

const VOLUME: VolumeId = VolumeId([11; 16]);
const SHARD: ShardId = ShardId(3);
const EPOCH: OwnerEpoch = OwnerEpoch(5);
const GRANT: Attachment = Attachment {
    generation: 1,
    writer: [7; 16],
};

const REPLACEMENT: Attachment = Attachment {
    generation: 2,
    writer: [8; 16],
};

fn approve_block_writes(dir: &Path, acknowledged: impl FnOnce() -> Result<()>) -> Result<()> {
    let path = dir.join("pool");
    let [a, b] = [dir.join("a"), dir.join("b")];
    let access = Access {
        volume: VOLUME,
        shard: SHARD,
        owner_epoch: EPOCH,
        attachment: GRANT,
    };
    let store = Arc::new(Store::new(
        Group::create_image(&path, 64 << 20)?,
        Limits::default(),
    )?);
    let owner = NativeBlockShard::new(store.clone(), SHARD);
    owner.create_volume(VOLUME, EPOCH, (4 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, GRANT)?;
    owner.write(access, 0, &[3; 3 * SECTOR_BYTES])?;
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("fresh journal"),
    )?;
    let executor = Executor::<_, _, 4>::new(journal)?;
    let view = View::new(store.clone())?;
    let dispatch_one = || -> Result<(Receipt, Result<()>)> {
        let outcomes = executor
            .dispatch_batch(Duration::ZERO, |work: Work<'_, Mutation>| match work {
                Work::Mutations(items, publication) => {
                    assert_eq!(items.len(), 1);
                    let (receipt, mutation) = items.into_iter().next().unwrap();
                    let outcome = match mutation.prepare_batch(&owner, &view, &publication) {
                        Ok((mut stage, ctx)) => {
                            let (epoch, encoded, body) = stage.batch_parts();
                            let frames = if body.is_empty() {
                                &[][..]
                            } else {
                                std::slice::from_ref(&body)
                            };
                            let mut records = [BatchRecord {
                                batch_index: 0,
                                epoch,
                                encoded,
                                descriptor: &[],
                                frames,
                            }];
                            match publication.commit_batch(&mut records, |_, payload, record| {
                                ctx.project(&view, payload, record)
                            }) {
                                Ok(_) => {
                                    ctx.record_access(&owner);
                                    Ok(())
                                }
                                Err(err) => Err(err),
                            }
                        }
                        Err(err) => Err(err),
                    };
                    BatchOutcomes::single((receipt, outcome))
                }
                Work::Barrier(..) => unreachable!(),
            })?
            .expect("ready Block command");
        assert_eq!(outcomes.len(), 1);
        Ok(outcomes.into_iter().next().unwrap())
    };
    let submit = |request: Request, body: Option<Bytes>| -> Result<()> {
        let receipt = executor.register(request.footprint())?;
        executor.prepared(receipt, request.prepare(&owner, body)?)?;
        let (actual, result) = dispatch_one()?;
        assert_eq!(actual, receipt);
        result
    };

    let mut read = [0; 3 * SECTOR_BYTES];
    let writer = store.begin_write()?;
    submit(
        Request::new(access, SECTOR_BYTES as u64, 2 * SECTOR_BYTES)?,
        Some(Bytes::from_static(&[19; 2 * SECTOR_BYTES])),
    )?;
    view.read(&owner, access, 0, &mut read)?;
    assert_eq!(read[..SECTOR_BYTES], [3; SECTOR_BYTES]);
    assert_eq!(read[SECTOR_BYTES..], [19; 2 * SECTOR_BYTES]);
    writer.abort()?;

    let cut = executor.checkpoint_prepared(
        1,
        |_| Ok(()),
        |_, tx, payload, record, decision| checkpoint(tx, payload, record, decision),
        |cut| view.retire(cut),
    )?;
    assert_eq!(cut.count(), 1);
    owner.read(access, 0, &mut read)?;
    assert_eq!(read[SECTOR_BYTES..], [19; 2 * SECTOR_BYTES]);
    let stale = Request::new(access, 2 * SECTOR_BYTES as u64, SECTOR_BYTES)?;
    let receipt = executor.register(stale.footprint())?;
    executor.prepared(
        receipt,
        stale.prepare(&owner, Some(Bytes::from_static(&[91; SECTOR_BYTES])))?,
    )?;
    owner.detach(VOLUME, EPOCH, GRANT)?;
    owner.attach(VOLUME, EPOCH, REPLACEMENT)?;
    let access = Access {
        attachment: REPLACEMENT,
        ..access
    };
    let (processed, outcome) = dispatch_one()?;
    assert_eq!(processed, receipt);
    assert!(matches!(outcome, Err(Error::Unauthorized)));
    submit(
        Request::new(access, SECTOR_BYTES as u64, SECTOR_BYTES)?,
        None,
    )?;
    acknowledged()
}

#[test]
#[ignore = "executed by the Block approval SIGKILL test"]
fn block_approval_crash_child() -> Result<()> {
    let path = std::env::var_os("GAMJA_BLOCK_APPROVAL_CRASH").ok_or(Error::InvalidArgument(
        "missing Block approval crash fixture",
    ))?;
    let dir = Path::new(&path);
    approve_block_writes(dir, || {
        fs::write(dir.join("acknowledged"), [])?;
        loop {
            std::thread::park();
        }
    })
}

#[test]
fn block_range_recovers_acknowledged_discard_after_sigkill() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "block::approval::tests::block_approval_crash_child",
            "--ignored",
        ])
        .env("GAMJA_BLOCK_APPROVAL_CRASH", dir.path())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !dir.path().join("acknowledged").exists() {
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("Block fixture did not reach its acknowledged discard");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.kill()?;
    assert_eq!(child.wait()?.signal(), Some(9));

    let path = dir.path().join("pool");
    let [a, b] = [dir.path().join("a"), dir.path().join("b")];
    let access = Access {
        volume: VOLUME,
        shard: SHARD,
        owner_epoch: EPOCH,
        attachment: REPLACEMENT,
    };
    let mut read = [0; 3 * SECTOR_BYTES];
    let store = reopen(&path)?;
    let owner = NativeBlockShard::new(store.clone(), SHARD);
    let view = View::new(store.clone())?;
    let journal = ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store.clone(), 1)?,
        ],
        |payload, record, decision| view.project(payload, record, decision),
    )?;
    view.read(&owner, access, 0, &mut read)?;
    assert_eq!(read[..SECTOR_BYTES], [3; SECTOR_BYTES]);
    assert_eq!(read[SECTOR_BYTES..2 * SECTOR_BYTES], [0; SECTOR_BYTES]);
    assert_eq!(read[2 * SECTOR_BYTES..], [19; SECTOR_BYTES]);

    let executor = Executor::<Footprint, Mutation, 4>::new(journal)?;
    let cut = executor.checkpoint_prepared(
        1,
        |_| Ok(()),
        |_, tx, payload, record, decision| checkpoint(tx, payload, record, decision),
        |cut| view.retire(cut),
    )?;
    assert_eq!(cut.count(), 1);
    owner.read(access, 0, &mut read)?;
    assert_eq!(read[SECTOR_BYTES..2 * SECTOR_BYTES], [0; SECTOR_BYTES]);
    assert_eq!(read[2 * SECTOR_BYTES..], [19; SECTOR_BYTES]);
    Ok(())
}

fn reopen(path: &Path) -> Result<Arc<Store>> {
    Ok(Arc::new(Store::new(
        Group::open(&[path.to_path_buf()])?,
        Limits::default(),
    )?))
}
