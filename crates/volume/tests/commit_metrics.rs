use std::time::Duration;
use volume::{
    Error, Limits, PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
    telemetry::TimingCounters,
};

fn observed_once(timing: &TimingCounters) {
    assert_eq!(timing.count, 1);
    assert_eq!(timing.histogram.iter().sum::<u64>(), 1);
    assert_eq!(timing.max_ns, timing.total_ns);
}

#[test]
fn one_app_commit_records_banked_barriers_and_noop_has_no_device_commit() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(
        Group::create_image(directory.path().join("metrics"), 32 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(store.telemetry().commit, Default::default());
    store
        .transaction(|tx| {
            tx.append_bytes(b"bounded payload")?;
            tx.put(b"key", b"value")
        })
        .unwrap();
    let first = store.telemetry().commit;
    for timing in [
        &first.writer_admission,
        &first.group_mutex_wait,
        &first.overlay_apply,
        &first.pending_write,
        &first.payload_flush,
        &first.root_publish,
        &first.witness_b,
        &first.device_commit,
        &first.transaction_commit,
    ] {
        observed_once(timing);
        assert_eq!(timing.errors, 0);
    }
    assert_eq!(first.io.flush_errors, 0);
    if cfg!(target_os = "linux") {
        // Banked Linux images combine both witness copies into one durable range write.
        assert_eq!(first.witness_a.count, 0);
        assert_eq!(first.io.flush_calls, 1);
        assert_eq!(first.io.data_flush_calls, 1);
        assert_eq!(first.io.all_flush_calls, 0);
    } else {
        observed_once(&first.witness_a);
        assert_eq!(first.witness_a.errors, 0);
        assert_eq!(first.io.flush_calls, 2);
        assert_eq!(first.io.all_flush_calls, 2);
    }
    assert!(first.io.write_calls >= 3);
    assert_eq!(
        first.io.write_requested_bytes,
        first.io.write_completed_bytes
    );
    assert_eq!(first.io.write_completed_bytes % PAGE_BYTES as u64, 0);
    let detailed = [
        &first.pending_write,
        &first.payload_flush,
        &first.root_publish,
        &first.witness_a,
        &first.witness_b,
    ];
    assert!(detailed.iter().map(|time| time.total_ns).sum::<u64>() <= first.device_commit.total_ns);
    assert!(first.device_commit.total_ns <= first.transaction_commit.total_ns);
    store.transaction(|_| Ok(())).unwrap();
    let noop = store.telemetry().commit;
    assert_eq!(noop.transaction_commit.count, 2);
    assert_eq!(noop.overlay_apply.count, 2);
    assert_eq!(noop.device_commit, first.device_commit);
    assert_eq!(noop.io, first.io);
    assert_eq!(store.get(b"key").unwrap().unwrap().as_slice(), b"value");
}

#[test]
fn busy_and_timeout_admission_are_errors_without_group_mutex_samples() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(
        Group::create_image(directory.path().join("admission"), 1 << 20).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let active = store.begin_write().unwrap();
    assert!(matches!(
        store.begin_write(),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.begin_write_wait(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    drop(active);
    let counters = store.telemetry().commit;
    assert_eq!(counters.writer_admission.count, 3);
    assert_eq!(counters.writer_admission.errors, 2);
    assert_eq!(counters.writer_admission.histogram.iter().sum::<u64>(), 3);
    assert_eq!(counters.group_mutex_wait.count, 1);
    assert_eq!(counters.transaction_commit.count, 0);
    assert_eq!(store.activity().write_waiters, 0);
}

#[test]
fn faulted_barriers_record_only_reached_stages_and_preserve_fencing() {
    for event in 1..=5 {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fault");
        let store = Store::new(
            Group::create_image(&path, 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap();
        let mut tx = store.begin_write().unwrap();
        tx.append_bytes(&[5; PAGE_BYTES]).unwrap();
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailBefore,
        }))
        .unwrap();
        assert!(tx.commit().is_err());
        assert!(store.is_fenced());
        let counters = store.telemetry().commit;
        assert_eq!(counters.device_commit.errors, 1);
        assert_eq!(counters.transaction_commit.errors, 1);
        assert_eq!(counters.root_publish.count, 1);
        assert_eq!(counters.root_publish.errors, u64::from(event == 1));
        assert_eq!(counters.payload_flush.count, u64::from(event >= 2));
        assert_eq!(counters.payload_flush.errors, u64::from(event == 2));
        assert_eq!(counters.witness_a.count, u64::from(event >= 3));
        assert_eq!(counters.witness_a.errors, u64::from(event == 3));
        assert_eq!(counters.witness_b.count, u64::from(event >= 4));
        assert_eq!(counters.witness_b.errors, u64::from(event >= 4));
        assert_eq!(counters.io.flush_calls, u64::from(event >= 3));
        assert_eq!(counters.io.flush_errors, 0); // FailBefore never invokes the sync API.
        drop(store);
        let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
        assert!(!reopened.is_fenced());
    }
}
