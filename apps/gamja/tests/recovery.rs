use std::{
    env, fs,
    io::Cursor,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use blob::BlobStore;
use contracts::{BlobPort, MetadataPort};
use metadata::MetadataStore;
use model::{DatasetId, OperationDecision, OperationId, UploadRequest};
use storage::Storage;

const CACHE: usize = 1024 * 1024;

fn request() -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(1),
        operation_id: OperationId(7),
        key: "crash/key".into(),
        expected_generation: 0,
    }
}

fn payload() -> Vec<u8> {
    (0..200_000).map(|i| (i % 239) as u8).collect()
}

#[test]
#[ignore = "subprocess worker, invoked explicitly by the two crash tests"]
fn crash_worker() {
    let root = env::var_os("GAMJA_CRASH_ROOT").expect("worker requires root");
    let root = Path::new(&root);
    let metadata = MetadataStore::open(root.join("metadata.redb"), CACHE).unwrap();
    let blob = BlobStore::open(root.join("blob")).unwrap();
    let request = request();
    metadata.begin_upload(&request).unwrap();
    let receipt = blob
        .prepare(
            request.dataset_id,
            request.operation_id,
            &mut Cursor::new(payload()),
        )
        .unwrap();
    if env::var("GAMJA_CRASH_POINT").unwrap() == "committed" {
        metadata.commit_upload(&request, &receipt).unwrap();
    }
    fs::write(root.join("ready"), b"ready").unwrap();
    loop {
        thread::park();
    }
}

fn kill_at(root: &Path, point: &str) {
    fs::create_dir(root).unwrap();
    drop(MetadataStore::create(root.join("metadata.redb"), CACHE).unwrap());
    drop(BlobStore::create(root.join("blob")).unwrap());
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "crash_worker"])
        .env("GAMJA_CRASH_ROOT", root)
        .env("GAMJA_CRASH_POINT", point)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !root.join("ready").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("crash worker exited before boundary: {status}");
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("crash worker did not reach boundary");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn killed_after_prepare_keeps_unpublished_data_until_explicit_abort() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("store");
    kill_at(&root, "prepared");
    let metadata = MetadataStore::open(root.join("metadata.redb"), CACHE).unwrap();
    let blob = BlobStore::open(root.join("blob")).unwrap();
    let receipt = blob
        .prepare(DatasetId(1), OperationId(7), &mut Cursor::new(payload()))
        .unwrap();
    let mut read = Vec::new();
    blob.read_range(&receipt, 0, receipt.logical_bytes, &mut read)
        .unwrap();
    assert_eq!(read, payload());
    let storage = Storage::new(metadata, blob);
    assert!(storage.head(DatasetId(1), "crash/key").is_err());
    let batch = storage.reconcile(None, 128).unwrap();
    assert_eq!(batch.pending, 1);
    assert_eq!(batch.applied, 0);
    assert!(matches!(
        storage
            .abort(DatasetId(1), OperationId(7))
            .unwrap()
            .decision,
        OperationDecision::Aborted(_)
    ));
}

#[test]
fn killed_after_metadata_commit_is_readable_before_blob_finalization() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("store");
    kill_at(&root, "committed");
    let metadata = MetadataStore::open(root.join("metadata.redb"), CACHE).unwrap();
    let blob = BlobStore::open(root.join("blob")).unwrap();
    let storage = Storage::new(metadata, blob);
    let mut read = Vec::new();
    storage
        .read_range(
            DatasetId(1),
            "crash/key",
            0,
            payload().len() as u64,
            &mut read,
        )
        .unwrap();
    assert_eq!(read, payload());
    assert_eq!(storage.reconcile(None, 128).unwrap().applied, 1);
    assert!(matches!(
        storage
            .abort(DatasetId(1), OperationId(7))
            .unwrap()
            .decision,
        OperationDecision::Committed(_)
    ));
    assert_eq!(storage.reconcile(None, 128).unwrap().applied, 1);
}
