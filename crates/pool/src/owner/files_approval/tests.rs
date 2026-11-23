use super::*;
use crate::block::{NativeBlockShard, approval as block};
use contracts::{
    block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::model::{Kind, SetAttributes};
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
use volume::{
    Limits,
    journal::{
        Shard,
        approval::{ApprovalJournal, Executor, Work},
    },
};

const DATASET: DatasetId = DatasetId(23);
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
    Files(Mutation),
    Block(block::Mutation),
}

fn approve_mixed(dir: &Path, acknowledged: impl FnOnce(u64) -> Result<()>) -> Result<()> {
    let image = dir.join("group");
    let a = dir.join("lane-a");
    let b = dir.join("lane-b");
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
    let files_view = View::new(pool.store.clone())?;
    let block_view = block::View::new(pool.store.clone())?;
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, pool.store.clone(), 0)?,
            Shard::create_segmented(&b, pool.store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal"),
    )?;
    let executor = Executor::<Footprint, Command, 4>::new(journal)?;
    let overwrite = Request::new(DATASET, inode, 0)?;
    let overwrite_receipt = executor.register(overwrite.footprint())?;
    executor.prepared(
        overwrite_receipt,
        Command::Files(overwrite.prepare(Bytes::from_static(&[4; BLOCK_BYTES]))?),
    )?;
    let append = Request::new(DATASET, inode, BLOCK_BYTES as u64)?;
    let append_receipt = executor.register(append.footprint())?;
    executor.prepared(
        append_receipt,
        Command::Files(append.prepare(Bytes::from_static(&[5; BLOCK_BYTES]))?),
    )?;
    let block_write = block::Request::new(BLOCK, 0, SECTOR_BYTES)?;
    let block_receipt = executor.register(block_write.footprint())?;
    executor.prepared(
        block_receipt,
        Command::Block(
            block_write.prepare(&block_owner, Some(Bytes::from_static(&[7; SECTOR_BYTES])))?,
        ),
    )?;
    let writer = pool.store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (rechecking, staged) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let executor = &executor;
        let pool = &pool;
        let files = &files;
        let files_view = &files_view;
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
            mutation.approve(&block_owner, &block_view, publication)
        });
        resume.send(()).unwrap();
        result?.expect("independent Block ACK").1?;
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

    let cut = executor.checkpoint(
        2,
        |tx, payload, record, decision| {
            if block::matches(&decision) {
                block::checkpoint(tx, payload, record, decision)
            } else {
                checkpoint(tx, &pool, &files, payload, record, decision)
            }
        },
        |cut| {
            // The old File edit is still resident when the root has advanced.
            check_files(&files_view, &files, inode)?;
            files_view.retire(cut)?;
            block_view.retire(cut)
        },
    )?;
    assert_eq!(cut.count(), 2);
    acknowledged(inode)
}

fn check_files(view: &View, files: &Files, inode: u64) -> Result<()> {
    let mut output = [0; 2 * BLOCK_BYTES];
    assert_eq!(
        view.read(files, inode, 0, &mut output, |_| Ok(()))?,
        output.len()
    );
    assert_eq!(output[..BLOCK_BYTES], [4; BLOCK_BYTES]);
    assert_eq!(output[BLOCK_BYTES..], [5; BLOCK_BYTES]);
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
fn one_store_checkpoints_block_and_files_and_replays_pending_eof_after_sigkill() -> Result<()> {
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
    let a = dir.path().join("lane-a");
    let b = dir.path().join("lane-b");
    let pool = Pool::open(&[image], Limits::default())?;
    let files = pool.filesystem(DATASET, false)?;
    let files_view = View::new(pool.store.clone())?;
    let journal = ApprovalJournal::recover(
        [
            Shard::open(&a, pool.store.clone(), 0)?,
            Shard::open(&b, pool.store.clone(), 1)?,
        ],
        |payload, record, decision| {
            assert!(matches(&decision));
            files_view.project(payload, record, decision)
        },
    )?;
    let mut block_data = [0; SECTOR_BYTES];
    NativeBlockShard::new(pool.store.clone(), SHARD).read(BLOCK, 0, &mut block_data)?;
    assert_eq!(block_data, [7; SECTOR_BYTES]);
    check_files(&files_view, &files, inode)?;

    let executor = Executor::<Footprint, Command, 4>::new(journal)?;
    assert_eq!(
        executor
            .checkpoint(
                1,
                |tx, payload, record, decision| checkpoint(
                    tx, &pool, &files, payload, record, decision
                ),
                |cut| files_view.retire(cut),
            )?
            .count(),
        1
    );
    assert_eq!(
        files.getattr(inode).map_err(file_error)?.size,
        2 * BLOCK_BYTES as u64
    );
    check_files(&files_view, &files, inode)
}
