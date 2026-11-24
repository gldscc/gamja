use model::io::{Class, with_class};
use std::{process::Command, sync::Arc};
use volume::{
    Limits, PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group, IoOp},
    journal::Shard,
};

const ISOLATED_ENV: &str = "GAMJA_DEVICE_QUEUE_ISOLATED";

#[test]
fn queue_shares_backing_and_reopens_acknowledged_volume_and_journal_data() {
    // `DeviceQueue` is process-local per backing device (`IoDomain`); isolate this
    // test in its own child process so multi-threaded `cargo test` runs on the same
    // filesystem do not share inflight counters or queue caps with sibling tests.
    if std::env::var_os(ISOLATED_ENV).is_none() {
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .env(ISOLATED_ENV, "1")
            .args([
                "--exact",
                "device_queue::queue_shares_backing_and_reopens_acknowledged_volume_and_journal_data",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated device_queue subprocess failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status,
        );
        return;
    }

    let fixture = tempfile::tempdir().unwrap();
    let image = fixture.path().join("volume");
    let journal_path = fixture.path().join("journal");
    let limits = Limits {
        max_read_views: 2,
        max_transfer_bytes: PAGE_BYTES,
        ..Limits::default()
    };
    let store = Arc::new(
        Store::new(
            Group::create_image(&image, 64 << 20).unwrap(),
            limits.clone(),
        )
        .unwrap(),
    );
    let journal = Shard::create_segmented(&journal_path, store.clone(), 0).unwrap();
    assert!(store.device_io_stats().unwrap().is_empty());
    store.enable_device_queue().unwrap();

    with_class(Class::Block, || {
        store.transaction(|tx| tx.put(b"block-root", b"acknowledged"))
    })
    .unwrap();
    let record = with_class(Class::S3, || {
        journal
            .append_parts(&[7; PAGE_BYTES], &[9; 512])?
            .publish(b"object-root")
    })
    .unwrap();
    let extent = record.extent();
    let [device]: [_; 1] = store.device_io_stats().unwrap().try_into().unwrap();
    assert_eq!(device.max_inflight_bytes, PAGE_BYTES * 2);
    assert!(device.by_class[Class::Block as usize].completed_bytes >= PAGE_BYTES as u64);
    assert!(device.by_class[Class::S3 as usize].completed_bytes >= (PAGE_BYTES + 512) as u64);
    assert!(device.by_op[IoOp::Flush as usize].operations > 0);
    assert_eq!(device.inflight, 0);

    drop(journal.append(b"unpublished body").unwrap());
    let mut rejected = store.begin_write().unwrap();
    rejected.put(b"unpublished root", b"candidate").unwrap();
    rejected
        .inject_fault(Some(FaultInjection {
            event: 2,
            action: FaultAction::FailBefore,
        }))
        .unwrap();
    assert!(rejected.commit().is_err());
    drop((record, journal, store));

    let store = Arc::new(Store::new(Group::open(&[image]).unwrap(), limits).unwrap());
    store.enable_device_queue().unwrap();
    let journal = Shard::open(&journal_path, store.clone(), 0).unwrap();
    assert_eq!(
        store.get(b"block-root").unwrap().unwrap().as_ref(),
        b"acknowledged"
    );
    assert!(store.get(b"unpublished root").unwrap().is_none());
    assert!(journal.has_pending().unwrap());
    let mut recovered = [0; PAGE_BYTES + 512];
    journal.read_payload(extent, &mut recovered).unwrap();
    assert_eq!(recovered[..PAGE_BYTES], [7; PAGE_BYTES]);
    assert_eq!(recovered[PAGE_BYTES..], [9; 512]);
    let next = journal
        .append(b"after-reopen")
        .unwrap()
        .publish(b"next")
        .unwrap();
    assert_eq!(next.sequence(), 2);
}
