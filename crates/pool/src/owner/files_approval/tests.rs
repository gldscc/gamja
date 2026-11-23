use super::*;
use crate::{
    block::{NativeBlockShard, approval as block},
    object_approval as s3,
};
use contracts::{
    block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::model::{Kind, SetAttributes};
use model::ObjectCondition;
use std::{
    cell::Cell,
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command as ChildCommand,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use volume::{Limits, journal::approval::Work};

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

fn approve_mixed(dir: &Path, acknowledged: impl FnOnce(u64) -> Result<()>) -> Result<()> {
    let image = dir.join("group");
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let files = pool.filesystem(DATASET, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(file_error)?;
    files
        .write(inode, 0, &[1; BLOCK_BYTES])
        .map_err(file_error)?;
    let block_owner = NativeBlockShard::new(pool.store.clone(), SHARD);
    block_owner.create_volume(BLOCK.volume, BLOCK.owner_epoch, SECTOR_BYTES as u64)?;
    block_owner.attach(BLOCK.volume, BLOCK.owner_epoch, BLOCK.attachment)?;
    pool.user_objects().put_object_bytes(
        BUCKET,
        "before-binding",
        b"existing object",
        ObjectCondition::Missing,
        &[3],
    )?;
    drop((block_owner, files, pool));
    Pool::bind_shared_approval(std::slice::from_ref(&image), Limits::default())?;
    let bound = Pool::open_shared::<Command, 4>(std::slice::from_ref(&image), Limits::default())?;
    let pool = &bound.pool;
    let shared = &bound.shared;
    let files = pool.filesystem(DATASET, false)?;
    let block_owner = NativeBlockShard::new(pool.store.clone(), SHARD);
    let executor = &shared.executor;
    let files_view = &shared.files;
    let block_view = &shared.block;
    let s3_view = &shared.objects;
    let overwrite = Request::new(DATASET, inode, 0, BLOCK_BYTES)?;
    let overwrite_receipt = executor.register(overwrite.footprint())?;
    executor.prepared(
        overwrite_receipt,
        Command::Files(Box::new(
            overwrite.prepare(Bytes::from_static(&[4; BLOCK_BYTES]))?,
        )),
    )?;
    let append = Request::new(DATASET, inode, BLOCK_BYTES as u64 - 3, BLOCK_BYTES + 3)?;
    let append_receipt = executor.register(append.footprint())?;
    executor.prepared(
        append_receipt,
        Command::Files(Box::new(
            append.prepare(Bytes::from_static(&[5; BLOCK_BYTES + 3]))?,
        )),
    )?;
    let block_write = block::Request::new(BLOCK, 0, SECTOR_BYTES)?;
    let block_receipt = executor.register(block_write.footprint())?;
    executor.prepared(
        block_receipt,
        Command::Block(
            block_write.prepare(&block_owner, Some(Bytes::from_static(&[7; SECTOR_BYTES])))?,
        ),
    )?;
    let put = s3::Request::new(pool, BUCKET, KEY.into(), ObjectCondition::Missing, vec![9])?;
    let put_receipt = executor.register(put.footprint())?;
    executor.prepared(
        put_receipt,
        Command::S3(Box::new(
            put.prepare(pool, &Bytes::from_static(&[9; 64 * 1024]))?,
        )),
    )?;
    let writer = pool.store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (rechecking, staged) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let files = &files;
        let blocked = scope.spawn(move || {
            executor.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, overwrite_receipt);
                let Work::Mutation(Command::Files(mutation), publication) = work else {
                    unreachable!()
                };
                let first = Cell::new(true);
                mutation.approve(pool, files, files_view, publication, |_| {
                    if !first.replace(false) {
                        rechecking.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(3)).unwrap();
                    }
                    Ok(())
                })
            })
        });
        staged.recv_timeout(Duration::from_secs(3)).unwrap();
        let result = executor.dispatch(Duration::ZERO, |receipt, work| {
            assert_eq!(
                receipt, block_receipt,
                "the append must wait for its inode predecessor"
            );
            let Work::Mutation(Command::Block(mutation), publication) = work else {
                unreachable!()
            };
            mutation.approve(&block_owner, block_view, publication)
        });
        result?.expect("independent Block ACK").1?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| {
                let Work::Mutation(Command::S3(mutation), publication) = work else {
                    unreachable!()
                };
                mutation.approve(pool, s3_view, publication, || Ok(11))
            })?
            .expect("independent S3 ACK");
        assert_eq!(receipt, put_receipt);
        assert_eq!(result?.application_metadata, [9]);
        resume.send(()).unwrap();
        blocked.join().unwrap()?.expect("Files ACK").1?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| {
                let Work::Mutation(Command::Files(mutation), publication) = work else {
                    unreachable!()
                };
                mutation.approve(pool, files, files_view, publication, |_| Ok(()))
            })?
            .expect("ready append");
        assert_eq!(receipt, append_receipt);
        result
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
    let put_receipt = executor.register(put.footprint())?;
    executor.prepared(
        put_receipt,
        Command::S3(Box::new(
            put.prepare(pool, &Bytes::from_static(&[10; 64 * 1024]))?,
        )),
    )?;
    let (receipt, result) = executor
        .dispatch(Duration::ZERO, |_, work| {
            let Work::Mutation(Command::S3(mutation), publication) = work else {
                unreachable!()
            };
            mutation.approve(pool, s3_view, publication, || Ok(11))
        })?
        .expect("S3 update");
    assert_eq!(receipt, put_receipt);
    assert_eq!(result?.generation, 2);

    drop(files);
    let cut = bound.checkpoint(3)?;
    assert_eq!(cut.count(), 3);
    let files = pool.filesystem(DATASET, false)?;
    check_files(files_view, &files, inode)?;
    assert_eq!(s3_view.head(pool, BUCKET, KEY)?.generation, 2);
    acknowledged(inode)
}

fn check_files(view: &View, files: &Files, inode: u64) -> Result<()> {
    let mut output = [0; 2 * BLOCK_BYTES];
    assert_eq!(
        view.read(files, inode, 0, &mut output, |_| Ok(()))?,
        output.len()
    );
    let mismatch = output
        .iter()
        .enumerate()
        .position(|(offset, byte)| *byte != if offset < BLOCK_BYTES - 3 { 4 } else { 5 });
    assert_eq!(mismatch, None, "mixed Files WRITE contents differ");
    Ok(())
}

#[test]
#[ignore = "executed by the mixed approval SIGKILL test"]
fn mixed_approval_crash_child() -> Result<()> {
    let fixture = std::env::var_os("GAMJA_MIXED_APPROVAL_CRASH").ok_or(Error::InvalidArgument(
        "missing mixed approval crash fixture",
    ))?;
    let dir = Path::new(&fixture);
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
            panic!("mixed fixture did not acknowledge the EOF append");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill()?;
    assert_eq!(child.wait()?.signal(), Some(9));
    let inode = u64::from_be_bytes(fs::read(marker)?.try_into().expect("inode marker"));
    let image = dir.path().join("group");
    assert!(matches!(
        Pool::open(std::slice::from_ref(&image), Limits::default()),
        Err(Error::Conflict(_))
    ));
    let bound = Pool::open_shared::<Command, 4>(&[image], Limits::default())?;
    let pool = &bound.pool;
    let shared = &bound.shared;
    let files = pool.filesystem(DATASET, false)?;
    let files_view = &shared.files;
    let s3_view = &shared.objects;
    let mut block_data = [0; SECTOR_BYTES];
    NativeBlockShard::new(pool.store.clone(), SHARD).read(BLOCK, 0, &mut block_data)?;
    assert_eq!(block_data, [7; SECTOR_BYTES]);
    check_files(files_view, &files, inode)?;
    let mut object_bytes = Vec::new();
    let object = s3_view.copy(pool, BUCKET, KEY, &mut object_bytes)?;
    assert_eq!(object.application_metadata, [10]);
    assert_eq!(object.generation, 2);
    assert_eq!(object_bytes, vec![10; 64 * 1024]);
    let mut existing = Vec::new();
    let original = s3_view.copy(pool, BUCKET, "before-binding", &mut existing)?;
    assert_eq!(existing, b"existing object");
    assert_eq!(original.application_metadata, [3]);

    let cut = bound.checkpoint(2)?;
    assert_eq!(cut.count(), 2);
    assert_eq!(
        files.getattr(inode).map_err(file_error)?.size,
        2 * BLOCK_BYTES as u64
    );
    check_files(files_view, &files, inode)?;
    let mut actual = Vec::new();
    assert_eq!(s3_view.copy(pool, BUCKET, KEY, &mut actual)?, object);
    assert_eq!(actual, object_bytes);
    Ok(())
}

#[test]
fn request_rejects_range_exceeding_i64_max() -> Result<()> {
    let limit = i64::MAX as u64;
    Request::new(DATASET, 1, limit - 4, 4)?;
    for (offset, bytes) in [
        (0, 0),
        (limit - 4, 5),
        (limit, 1),
        (u64::MAX, 1),
        (0, filesystem::ApprovedWrite::MAX_BYTES + 1),
    ] {
        assert!(matches!(
            Request::new(DATASET, 1, offset, bytes),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}
