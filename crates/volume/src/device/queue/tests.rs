use super::{
    io_file::IoFile,
    scheduler::{DeviceQueue, FILES_FLUSH, IoDomain, IoLimits, IoOp, State},
};
use model::io::{self as owner, Class};
use std::{
    fs::File,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

#[test]
fn files_payload_flush_yields_to_one_queued_foreground_barrier() {
    let limits = IoLimits::new(2, 4096).unwrap();
    let block = Class::Block as usize * IoOp::ALL.len() + IoOp::DurableWrite as usize;
    let mut state = State::default();
    state.next = FILES_FLUSH;
    state.waiting[FILES_FLUSH] = 1;
    assert_eq!(state.turn(limits), Some(FILES_FLUSH));
    state.waiting[block] = 2;
    assert_eq!(state.turn(limits), Some(block));
    state.waiting[block] -= 1;
    state.advance(block);
    assert_eq!(state.turn(limits), Some(FILES_FLUSH));
    state.waiting[FILES_FLUSH] = 0;
    state.advance(FILES_FLUSH);
    assert_eq!(state.turn(limits), Some(block));
    assert!(!state.files_flush_yielded);
}

#[test]
fn durable_submission_leaves_room_for_foreground_reads_and_records_wait() {
    let queue = DeviceQueue::new_for_test(IoDomain::Unknown);
    queue.enable(IoLimits::new(2, 4096).unwrap()).unwrap();
    let timeout = Duration::from_secs(5);
    thread::scope(|scope| {
        let (first_tx, first_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let queue = &queue;
        let first = scope.spawn(move || {
            owner::with_class(Class::Background, || {
                queue.run(IoOp::DurableWrite, 4096, None, || {
                    first_tx.send(()).unwrap();
                    release_rx.recv_timeout(timeout).unwrap();
                    Ok(4096)
                })
            })
        });
        first_rx.recv_timeout(timeout).unwrap();
        let second = scope.spawn(move || {
            owner::with_class(Class::Block, || queue.run(IoOp::Flush, 0, None, || Ok(0)))
        });
        let since = Instant::now();
        while queue.stats().unwrap().waiters == 0 {
            assert!(since.elapsed() < timeout, "flush did not queue");
            thread::yield_now();
        }
        owner::with_class(Class::Nfs, || {
            queue.run(IoOp::Read, 4096, None, || Ok(4096))
        })
        .unwrap();
        assert_eq!(queue.stats().unwrap().waiters, 1);
        release_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
    });
    let stats = queue.stats().unwrap();
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.inflight_bytes, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.peak_inflight, 2);
    assert_eq!(stats.peak_inflight_bytes, 8192);
    assert_eq!(stats.peak_waiters, 1);
    assert_eq!(stats.by_class[Class::Nfs as usize].completed_bytes, 4096);
    assert_eq!(stats.by_op[IoOp::Flush as usize].waited, 1);
    assert!(stats.by_op[IoOp::Flush as usize].wait_ns > 0);
    assert_eq!(stats.lane(Class::Block, IoOp::Flush).waited, 1);
    assert_eq!(stats.lane(Class::Nfs, IoOp::Flush).operations, 0);
    assert_eq!(
        stats
            .lane(Class::Background, IoOp::DurableWrite)
            .completed_bytes,
        4096
    );
}

#[test]
fn durable_queue_drains_contending_lanes_and_multiple_waiters_on_one_lane() {
    let queue = Arc::new(DeviceQueue::new_for_test(IoDomain::Unknown));
    queue.enable(IoLimits::new(2, 4096).unwrap()).unwrap();
    let timeout = Duration::from_secs(5);
    let (release_tx, release_rx) = mpsc::channel();
    let (active_tx, active_rx) = mpsc::channel();
    let active = Arc::clone(&queue);
    let first = thread::spawn(move || {
        active.run(IoOp::Flush, 0, None, || {
            active_tx.send(()).unwrap();
            release_rx.recv_timeout(timeout).unwrap();
            Ok(0)
        })
    });
    active_rx.recv_timeout(timeout).unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    for class in [
        Class::Block,
        Class::Block,
        Class::Block,
        Class::S3,
        Class::Nfs,
    ] {
        let queue = Arc::clone(&queue);
        let done = done_tx.clone();
        thread::spawn(move || {
            owner::with_class(class, || {
                queue.run(IoOp::DurableWrite, 4096, None, || Ok(4096))
            })
            .unwrap();
            done.send(()).unwrap();
        });
    }
    let start = Instant::now();
    while queue.stats().unwrap().waiters != 5 {
        assert!(start.elapsed() < timeout, "durable writes did not queue");
        thread::yield_now();
    }
    release_tx.send(()).unwrap();
    first.join().unwrap().unwrap();
    for _ in 0..5 {
        done_rx.recv_timeout(timeout).unwrap();
    }
    let stats = queue.stats().unwrap();
    let writes = stats.by_op[IoOp::DurableWrite as usize];
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(writes.waited, 5);
    assert_eq!(writes.blocked_by_durable, 5);
    assert_eq!(writes.wakeups - writes.reparks, 5);
}

#[test]
fn sibling_files_reuse_the_directory_queue() {
    let dir = tempfile::tempdir().unwrap();
    let directory = IoFile::new(File::open(dir.path()).unwrap());
    let file = File::create(dir.path().join("segment")).unwrap();
    let file = IoFile::from_directory(file, &directory).unwrap();
    assert!(Arc::ptr_eq(&directory.queue, &file.queue));
}

#[test]
fn locked_io_file_holds_flock_until_final_arc_clone_drops() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.img");
    let file = File::create_new(&path).unwrap();
    file.try_lock().unwrap();
    let mut locked = IoFile::new(file);
    locked.mark_locked();
    let primary = Arc::new(locked);
    let clone = Arc::clone(&primary);

    let contender = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(matches!(
        contender.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));

    drop(primary);
    assert!(matches!(
        contender.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));

    drop(clone);
    contender.try_lock().unwrap();
    contender.unlock().unwrap();
}
