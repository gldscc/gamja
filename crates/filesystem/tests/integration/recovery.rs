use crate::support::*;
use contracts::BlobPort;
use filesystem::{
    FileSystem,
    model::{Kind, SetAttributes},
};
use metadata::MetadataStore;
use model::{DatasetId, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

struct BoundaryBlob {
    inner: TestBlob,
    point: String,
    ready: PathBuf,
}
impl BoundaryBlob {
    fn stop(&self) {
        let mut ready = fs::File::create(&self.ready).unwrap();
        ready.write_all(b"boundary").unwrap();
        ready.sync_all().unwrap();
        loop {
            thread::park();
        }
    }
}
impl BlobPort for BoundaryBlob {
    fn prepare(
        &self,
        d: DatasetId,
        o: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let receipt = self.inner.prepare(d, o, input)?;
        if self.point == "prepared" {
            self.stop();
        }
        if self.point == "aborting" {
            return Err(
                io::Error::new(io::ErrorKind::ConnectionReset, "lost prepare reply").into(),
            );
        }
        Ok(receipt)
    }
    fn read_range(&self, r: &PreparedReceipt, o: u64, n: u64, out: &mut dyn Write) -> Result<()> {
        self.inner.read_range(r, o, n, out)
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        if (matches!(decision, OperationDecision::Committed(_))
            && (self.point == "published" || self.point == "truncate"))
            || (matches!(decision, OperationDecision::Aborted(_)) && self.point == "aborting")
        {
            self.stop();
        }
        self.inner.apply_decision(decision)
    }
}

#[test]
#[ignore = "subprocess worker invoked at explicit prepare/publication/abort crash boundaries"]
fn crash_worker() {
    let root = PathBuf::from(env::var_os("GAMJA_FS_CRASH_ROOT").unwrap());
    let point = env::var("GAMJA_FS_CRASH_POINT").unwrap();
    let store = open_store(&root);
    let metadata = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(BoundaryBlob {
        inner: TestBlob::new(store.clone()),
        point: point.clone(),
        ready: root.join("ready"),
    });
    let filesystem = FileSystem::open_database(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        metadata,
        blob,
    )
    .unwrap();
    let inode = filesystem.lookup(1, "file").unwrap();
    if point == "truncate" {
        filesystem
            .setattr(
                inode,
                &SetAttributes {
                    size: Some(BLOCK as u64 + 13),
                    ..Default::default()
                },
            )
            .unwrap();
    } else {
        filesystem.write(inode, 0, &bytes(31, 3 * BLOCK)).unwrap();
    }
    panic!("worker did not stop at configured boundary");
}

fn kill_at(root: &Path, point: &str) {
    let filesystem = create(root);
    let inode = filesystem
        .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    filesystem.write(inode, 0, &bytes(29, 3 * BLOCK)).unwrap();
    drop(filesystem);
    let mut child = Command::new(env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "recovery::crash_worker",
            "--nocapture",
        ])
        .env("GAMJA_FS_CRASH_ROOT", root)
        .env("GAMJA_FS_CRASH_POINT", point)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !root.join("ready").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("worker exited before {point}: {status}");
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("worker never reached {point}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn kill_after_blob_prepare_recovers_old_mapping_and_aborts_unpublished_intent() {
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "prepared");
    let filesystem = open(root.path());
    let inode = filesystem.lookup(1, "file").unwrap();
    assert_eq!(read(&filesystem, inode), bytes(29, 3 * BLOCK));
    assert!(filesystem.scan_pending_roots(None, 128).unwrap().is_empty());
    drop(filesystem);
    let filesystem = open(root.path());
    assert_eq!(read(&filesystem, inode), bytes(29, 3 * BLOCK));
}

#[test]
fn kill_after_filesystem_publication_recovers_all_blocks_before_finalization() {
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "published");
    let filesystem = open(root.path());
    let inode = filesystem.lookup(1, "file").unwrap();
    assert_eq!(read(&filesystem, inode), bytes(31, 3 * BLOCK));
    assert!(filesystem.scan_pending_roots(None, 128).unwrap().is_empty());
    drop(filesystem);
    let filesystem = open(root.path());
    assert_eq!(read(&filesystem, inode), bytes(31, 3 * BLOCK));
}

#[test]
fn kill_after_truncate_publication_cannot_resurrect_old_tail_on_growth() {
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "truncate");
    let filesystem = open(root.path());
    let inode = filesystem.lookup(1, "file").unwrap();
    let kept = BLOCK + 13;
    assert_eq!(filesystem.getattr(inode).unwrap().size, kept as u64);
    filesystem
        .setattr(
            inode,
            &SetAttributes {
                size: Some(3 * BLOCK as u64),
                ..Default::default()
            },
        )
        .unwrap();
    let result = read(&filesystem, inode);
    assert_eq!(&result[..kept], &bytes(29, 3 * BLOCK)[..kept]);
    assert!(result[kept..].iter().all(|byte| *byte == 0));
}

#[test]
fn kill_during_abort_notification_leaves_old_data_and_replayable_intent() {
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "aborting");
    let filesystem = open(root.path());
    let inode = filesystem.lookup(1, "file").unwrap();
    assert_eq!(read(&filesystem, inode), bytes(29, 3 * BLOCK));
    assert!(filesystem.scan_pending_roots(None, 128).unwrap().is_empty());
}
