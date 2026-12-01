#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::{
    block::{NativeBlockShard, approval as block},
    object_approval as s3,
    test_support::{create_file_inode, setup_block_vol},
};
use contracts::{
    block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::ObjectCondition;
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command as ChildCommand,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use volume::{
    Limits,
    journal::approval::{BatchOutcomes, BatchRecord, Work},
};

const DATASET: DatasetId = DatasetId(23);
const BUCKET: DatasetId = DatasetId(24);
const KEY: &str = "mixed/object";
const SHARD: ShardId = ShardId(1);
const BLOCK: BlockAccess = BlockAccess {
    volume: VolumeId([9; 16]),
    shard: SHARD,
    owner_epoch: OwnerEpoch(12),
    attachment: Attachment {
        generation: 1,
        writer: [8; 16],
    },
};

enum Command {
    Files(Box<Mutation>),
    Block(block::Mutation),
    S3(Box<s3::Mutation>),
}

fn dispatch_one_files(
    executor: &volume::journal::approval::Executor<crate::approval::Footprint, Command, 4>,
    pool: &Pool,
    files: &Files,
    files_view: &View,
    hook: impl Fn() + Send,
) -> Result<(volume::journal::approval::Receipt, Result<()>)> {
    Ok(executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, pub_) = work else {
                unreachable!()
            };
            let (rec, Command::Files(m)) = items.into_iter().next().unwrap() else {
                unreachable!()
            };
            let out = m
                .prepare_batch(pool, files, files_view, &pub_, |_| {
                    hook();
                    Ok(())
                })
                .and_then(|(mut st, mut ctx)| {
                    let (ep, enc, body) = st.batch_parts();
                    let frames = [body];
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: ep,
                        encoded: enc,
                        descriptor: &[],
                        frames: &frames,
                    }];
                    pub_.commit_batch(&mut records, |_, p, record| {
                        ctx.project(files_view, p, record)
                    })
                    .map(|_| ())
                });
            BatchOutcomes::single((rec, out))
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap())
}

fn approve_mixed(dir: &Path, acknowledged: impl FnOnce(u64) -> Result<()>) -> Result<()> {
    let image = dir.join("group");
    let (inode, _) = {
        let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
        let inode = create_file_inode(&pool, DATASET, "file")?;
        pool.filesystem(DATASET, false)?
            .write(inode, 0, &[1; BLOCK_BYTES])
            .map_err(file_error)?;
        setup_block_vol(&pool, SHARD, 9, 12, 1, 8, SECTOR_BYTES as u64)?;
        pool.user_objects().put_object_bytes(
            BUCKET,
            "before-binding",
            b"existing object",
            ObjectCondition::Missing,
            &[3],
        )?;
        (inode, ())
    };
    let bound =
        Pool::open_shared::<Command, 4>(std::slice::from_ref(&image), None, Limits::default())?;
    let (pool, shared) = (&bound.pool, &bound.shared);
    let (files, block_owner) = (
        pool.filesystem(DATASET, false)?,
        NativeBlockShard::new(pool.store.clone(), SHARD),
    );
    let (executor, files_view, block_view, s3_view) = (
        &shared.executor,
        &shared.files,
        &shared.block,
        &shared.objects,
    );

    let overwrite = Request::new(DATASET, inode, 0, BLOCK_BYTES)?;
    let ow_rec = executor.register(overwrite.footprint())?;
    executor.prepared(
        ow_rec,
        Command::Files(Box::new(
            overwrite.prepare(Bytes::from_static(&[4; BLOCK_BYTES]))?,
        )),
    )?;
    let append = Request::new(DATASET, inode, BLOCK_BYTES as u64 - 3, BLOCK_BYTES + 3)?;
    let app_rec = executor.register(append.footprint())?;
    executor.prepared(
        app_rec,
        Command::Files(Box::new(
            append.prepare(Bytes::from_static(&[5; BLOCK_BYTES + 3]))?,
        )),
    )?;

    let writer = pool.store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let ((rechecking, staged), (resume, released)) = (mpsc::channel(), mpsc::channel());
        let blocked = scope.spawn({
            let files = &files;
            move || {
                dispatch_one_files(executor, pool, files, files_view, move || {
                    rechecking.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                })
            }
        });
        staged.recv_timeout(Duration::from_secs(3)).unwrap();

        let bw = block::Request::new(BLOCK, 0, SECTOR_BYTES)?;
        let br = executor.register(bw.footprint())?;
        executor.prepared(
            br,
            Command::Block(bw.prepare(&block_owner, Some(Bytes::from_static(&[7; SECTOR_BYTES])))?),
        )?;
        let put = s3::Request::new(pool, BUCKET, KEY.into(), ObjectCondition::Missing, vec![9])?;
        let pr = executor.register(put.footprint())?;
        executor.prepared(
            pr,
            Command::S3(Box::new(
                put.prepare(pool, &Bytes::from_static(&[9; 64 * 1024]))?,
            )),
        )?;

        let mixed = executor
            .dispatch_batch(Duration::ZERO, |work| {
                let Work::Mutations(items, pub_) = work else {
                    unreachable!()
                };
                assert_eq!(items.len(), 2);
                let mut it = items.into_iter();
                let ((r0, Command::Block(bm)), (r1, Command::S3(sm))) =
                    (it.next().unwrap(), it.next().unwrap())
                else {
                    unreachable!()
                };
                let (mut bs, bc) = bm.prepare_batch(&block_owner, block_view, &pub_).unwrap();
                let (mut ss, mut sc) = sm
                    .prepare_batch(pool, s3_view, &pub_, 1, || Ok(11))
                    .unwrap();
                let ((be, benc, bb), (se, senc, sdesc, sit)) = (bs.batch_parts(), ss.batch_parts());
                let (bf, sf) = ([bb], sit.collect::<Vec<_>>());
                let mut records = [
                    BatchRecord {
                        batch_index: 0,
                        epoch: be,
                        encoded: benc,
                        descriptor: &[],
                        frames: &bf,
                    },
                    BatchRecord {
                        batch_index: 1,
                        epoch: se,
                        encoded: senc,
                        descriptor: sdesc,
                        frames: &sf,
                    },
                ];
                let mut out = BatchOutcomes::new();
                match pub_.commit_batch(&mut records, |idx, p, r| {
                    if idx == 0 {
                        bc.project(block_view, p, r)
                    } else {
                        sc.project(s3_view, p, r)
                    }
                }) {
                    Ok(_) => {
                        bc.record_access(&block_owner);
                        out.push((r0, Ok(None)));
                        out.push((r1, sc.take_object().map(Some)));
                    }
                    Err(e) => {
                        out.push((r0, Err(Error::OutcomeUnknown(e.to_string()))));
                        out.push((r1, Err(e)));
                    }
                }
                out
            })?
            .unwrap();
        let mut it = mixed.into_iter();
        let ((r0, b_res), (r1, s_res)) = (it.next().unwrap(), it.next().unwrap());
        assert_eq!((r0, r1), (br, pr));
        b_res?;
        assert_eq!(s_res?.unwrap().application_metadata, [9]);
        resume.send(()).unwrap();
        let (rec, res) = blocked.join().unwrap()?;
        assert_eq!(rec, ow_rec);
        res?;
        let (rec, res) = dispatch_one_files(executor, pool, &files, files_view, || {})?;
        assert_eq!(rec, app_rec);
        res
    })?;
    writer.abort()?;

    let old = s3_view.head(pool, BUCKET, KEY)?;
    let put = s3::Request::new(
        pool,
        BUCKET,
        KEY.into(),
        ObjectCondition::Version(old.version),
        vec![10],
    )?;
    let pr = executor.register(put.footprint())?;
    executor.prepared(
        pr,
        Command::S3(Box::new(
            put.prepare(pool, &Bytes::from_static(&[10; 64 * 1024]))?,
        )),
    )?;
    let (rec, res) = executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, pub_) = work else {
                unreachable!()
            };
            let (rec, Command::S3(m)) = items.into_iter().next().unwrap() else {
                unreachable!()
            };
            let out = m
                .prepare_batch(pool, s3_view, &pub_, 0, || Ok(11))
                .and_then(|(mut st, mut ctx)| {
                    let (ep, enc, desc, it) = st.batch_parts();
                    let frames: Vec<_> = it.collect();
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: ep,
                        encoded: enc,
                        descriptor: desc,
                        frames: &frames,
                    }];
                    pub_.commit_batch(&mut records, |_, p, r| ctx.project(s3_view, p, r))
                        .and_then(|_| ctx.take_object())
                });
            BatchOutcomes::single((rec, out))
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!((rec, res?.generation), (pr, 2));

    drop(files);
    assert_eq!(bound.checkpoint(3)?.count(), 3);
    check_files(files_view, pool.filesystem(DATASET, false)?.as_ref(), inode)?;
    assert_eq!(s3_view.head(pool, BUCKET, KEY)?.generation, 2);
    acknowledged(inode)
}

fn check_files(view: &View, files: &Files, inode: u64) -> Result<()> {
    let mut output = [0; 2 * BLOCK_BYTES];
    assert_eq!(
        view.read(files, inode, 0, &mut output, |_| Ok(()))?,
        output.len()
    );
    assert!(
        output
            .iter()
            .enumerate()
            .all(|(off, b)| *b == if off < BLOCK_BYTES - 3 { 4 } else { 5 })
    );
    Ok(())
}

#[test]
#[ignore = "executed by the mixed approval SIGKILL test"]
fn mixed_approval_crash_child() -> Result<()> {
    let dir = std::env::var_os("GAMJA_MIXED_APPROVAL_CRASH")
        .ok_or(Error::InvalidArgument("missing fixture"))?;
    let dir = Path::new(&dir);
    approve_mixed(dir, |inode| {
        fs::write(dir.join("ready"), inode.to_be_bytes())?;
        fs::rename(dir.join("ready"), dir.join("acknowledged"))?;
        loop {
            thread::park();
        }
    })
}

#[test]
fn one_store_checkpoints_block_files_and_s3_and_replays_pending_decisions_after_sigkill()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let marker = dir.path().join("acknowledged");
    let mut child = ChildCommand::new(std::env::current_exe()?)
        .args([
            "--exact",
            "owner::files_approval::tests::mixed_approval_crash_child",
            "--ignored",
        ])
        .env("GAMJA_MIXED_APPROVAL_CRASH", dir.path())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !marker.exists() {
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("mixed fixture did not acknowledge");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill()?;
    assert_eq!(child.wait()?.signal(), Some(9));
    let inode = u64::from_be_bytes(fs::read(marker)?.try_into().unwrap());
    let image = dir.path().join("group");
    assert!(matches!(
        Pool::open(std::slice::from_ref(&image), Limits::default()),
        Err(Error::Conflict(_))
    ));
    let bound = Pool::open_shared::<Command, 4>(&[image], None, Limits::default())?;
    let (pool, shared) = (&bound.pool, &bound.shared);
    let files = pool.filesystem(DATASET, false)?;
    let mut block_data = [0; SECTOR_BYTES];
    NativeBlockShard::new(pool.store.clone(), SHARD).read(BLOCK, 0, &mut block_data)?;
    assert_eq!(block_data, [7; SECTOR_BYTES]);
    check_files(&shared.files, &files, inode)?;

    let mut obj_bytes = Vec::new();
    let object = shared.objects.copy(pool, BUCKET, KEY, &mut obj_bytes)?;
    assert_eq!(
        (
            object.application_metadata.as_slice(),
            object.generation,
            obj_bytes.clone()
        ),
        (&[10][..], 2, vec![10; 64 * 1024])
    );
    let mut existing = Vec::new();
    let orig = shared
        .objects
        .copy(pool, BUCKET, "before-binding", &mut existing)?;
    assert_eq!(
        (existing.as_slice(), orig.application_metadata.as_slice()),
        (b"existing object".as_slice(), &[3][..])
    );

    assert_eq!(bound.checkpoint(2)?.count(), 2);
    assert_eq!(
        files.getattr(inode).map_err(file_error)?.size,
        2 * BLOCK_BYTES as u64
    );
    check_files(&shared.files, &files, inode)?;
    let mut actual = Vec::new();
    assert_eq!(shared.objects.copy(pool, BUCKET, KEY, &mut actual)?, object);
    assert_eq!(actual, obj_bytes);

    let limit = i64::MAX as u64;
    Request::new(DATASET, 1, limit - 4, 4)?;
    for (off, bytes) in [
        (0, 0),
        (limit - 4, 5),
        (limit, 1),
        (u64::MAX, 1),
        (0, filesystem::ApprovedWrite::MAX_BYTES + 1),
    ] {
        assert!(matches!(
            Request::new(DATASET, 1, off, bytes),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}
