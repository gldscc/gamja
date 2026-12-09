use super::{
    DeviceQueueRegistry,
    io_file::IoFile,
    record_io_stats,
    scheduler::{DeviceQueue, FILES_FLUSH, IoDomain, IoLimits, IoOp, State},
};
use crate::{DeviceQueueLimits, Error, Limits, PAGE_BYTES, Store, device::Group};
use model::io::{self as owner, Class};
use std::{
    fs::File,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

#[test]
fn unresolved_backing_ids_scope_queue_limits_and_stats() {
    // These synthetic device numbers are outside the range of Linux sysfs block devices.
    let first_id = u64::MAX;
    let second_id = u64::MAX - 1;
    DeviceQueueRegistry::new().scope(|| {
        let file = |id| IoFile::with_backing_id(tempfile::tempfile().unwrap(), id);
        let first = file(Some(first_id));
        let peer = file(Some(first_id));
        let second = file(Some(second_id));
        let unknown = file(None);
        assert!(Arc::ptr_eq(&first.queue, &peer.queue));
        assert!(Arc::ptr_eq(&unknown.queue, &file(None).queue));

        let first_limits = IoLimits::new(1, PAGE_BYTES).unwrap();
        let second_limits = IoLimits::new(2, PAGE_BYTES * 2).unwrap();
        first.enable_queue(first_limits).unwrap();
        second.enable_queue(second_limits).unwrap();
        assert_eq!(peer.queue.limits(), Some(first_limits));
        assert!(matches!(
            peer.enable_queue(second_limits),
            Err(Error::Conflict(_))
        ));
        assert_eq!(unknown.queue.limits(), None);

        let mut stats = Vec::new();
        for file in [&first, &peer, &second, &unknown] {
            record_io_stats(&mut stats, file.queue_stats());
        }
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].domain, IoDomain::DeviceId(first_id));
        assert_eq!(stats[0].max_inflight, 1);
        assert_eq!(stats[0].max_transfer_bytes, PAGE_BYTES);
        assert_eq!(stats[1].domain, IoDomain::DeviceId(second_id));
        assert_eq!(stats[1].max_inflight, 2);
        assert_eq!(stats[1].max_transfer_bytes, PAGE_BYTES * 2);
    });
}

#[test]
fn store_queue_conflict_leaves_earlier_backing_unconfigured() {
    let fixture = tempfile::tempdir().unwrap();
    let first = DeviceQueueRegistry::new();
    let second = DeviceQueueRegistry::new();
    let create_group = |name| Group::create_image(fixture.path().join(name), 64 << 20).unwrap();
    let limits = |depth| DeviceQueueLimits::new(depth, PAGE_BYTES);

    // Distinct registry scopes model two backings on a single test filesystem.
    let mut group = first.scope(|| create_group("first"));
    let first_peer =
        first.scope(|| Store::new(create_group("first-peer"), Limits::default()).unwrap());
    let second_peer =
        second.scope(|| Store::new(create_group("second-peer"), Limits::default()).unwrap());
    second_peer
        .enable_device_queue_with_queue_limits(limits(2))
        .unwrap();
    second.scope(|| {
        group
            .join_image(fixture.path().join("second"), 64 << 20)
            .unwrap()
    });
    let store = Store::new(group, Limits::default()).unwrap();

    assert!(first_peer.device_io_stats().unwrap().is_empty());
    assert!(matches!(
        store.enable_device_queue_with_queue_limits(limits(1)),
        Err(Error::Conflict(_))
    ));
    assert!(first_peer.device_io_stats().unwrap().is_empty());
    assert_eq!(second_peer.device_io_stats().unwrap()[0].max_inflight, 2);

    store
        .enable_device_queue_with_queue_limits(limits(2))
        .unwrap();
    assert_eq!(first_peer.device_io_stats().unwrap()[0].max_inflight, 2);
}

#[test]
fn concurrent_queue_activations_only_configure_the_winning_batch() {
    let shared = DeviceQueue::new_for_test(IoDomain::Unknown);
    let first = DeviceQueue::new_for_test(IoDomain::Unknown);
    let second = DeviceQueue::new_for_test(IoDomain::Unknown);
    let first_limits = IoLimits::new(1, PAGE_BYTES).unwrap();
    let second_limits = IoLimits::new(2, PAGE_BYTES).unwrap();
    let start = Barrier::new(2);

    let (first_result, second_result) = thread::scope(|scope| {
        let first_result = scope.spawn(|| {
            start.wait();
            DeviceQueue::enable_all(&[&first, &shared], first_limits)
        });
        start.wait();
        let second_result = DeviceQueue::enable_all(&[&second, &shared], second_limits);
        (first_result.join().unwrap(), second_result)
    });

    match (first_result, second_result) {
        (Ok(()), Err(Error::Conflict(_))) => {
            assert_eq!(shared.limits(), Some(first_limits));
            assert_eq!(first.limits(), Some(first_limits));
            assert_eq!(second.limits(), None);
        }
        (Err(Error::Conflict(_)), Ok(())) => {
            assert_eq!(shared.limits(), Some(second_limits));
            assert_eq!(first.limits(), None);
            assert_eq!(second.limits(), Some(second_limits));
        }
        results => panic!("expected one successful activation and one conflict, got {results:?}"),
    }
}

#[test]
fn device_queue_fairness_foreground_headroom_draining_and_directory_sharing() {
    // 1. Files payload flush yields once to a queued foreground barrier.
    {
        let limits = IoLimits::new(2, 4096).unwrap();
        let block = Class::Block as usize * IoOp::ALL.len() + IoOp::DurableWrite as usize;
        let mut state = State::default();
        state.next = FILES_FLUSH;
        state.waiting[FILES_FLUSH].push_back(Arc::default());
        assert_eq!(state.turn(limits), Some(FILES_FLUSH));
        state.waiting[block].resize_with(2, Arc::default);
        assert_eq!(state.turn(limits), Some(block));
        state.waiting[block].pop_front();
        state.advance(block);
        assert_eq!(state.turn(limits), Some(FILES_FLUSH));
        state.waiting[FILES_FLUSH].pop_front();
        state.advance(FILES_FLUSH);
        assert_eq!(state.turn(limits), Some(block));
        assert!(!state.files_flush_yielded);
    }

    // 2. Durable submission leaves room for foreground reads and records lane wait stats.
    {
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
                assert!(since.elapsed() < timeout);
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
        assert_eq!(
            (stats.inflight, stats.waiters, stats.peak_inflight),
            (0, 0, 2)
        );
        assert_eq!(stats.lane(Class::Block, IoOp::Flush).waited, 1);
        assert_eq!(stats.by_class[Class::Nfs as usize].completed_bytes, 4096);
    }

    // 3. Contending durable lanes and multiple waiters on one lane drain without losing wakeups.
    {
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
            assert!(start.elapsed() < timeout);
            thread::yield_now();
        }
        release_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        for _ in 0..5 {
            done_rx.recv_timeout(timeout).unwrap();
        }
        let stats = queue.stats().unwrap();
        let writes = stats.by_op[IoOp::DurableWrite as usize];
        assert_eq!((stats.inflight, stats.waiters, writes.waited), (0, 0, 5));
        assert_eq!((writes.wakeups, writes.reparks), (5, 0));
    }

    // 4. Sibling files reuse their parent directory's DeviceQueue.
    let dir = tempfile::tempdir().unwrap();
    let directory = IoFile::new(File::open(dir.path()).unwrap());
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            directory.queue.domain(),
            IoDomain::DeviceId(directory.metadata().unwrap().dev())
        );
    }
    let file = IoFile::from_directory(
        File::create(dir.path().join("segment")).unwrap(),
        &directory,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&directory.queue, &file.queue));
}

#[test]
fn saturated_device_queue_wakes_once_per_waiter() {
    const PER_LANE: usize = 6;
    const WAITERS: usize = 2 * PER_LANE;
    const TRANSFER: usize = crate::PAGE_BYTES;
    let timeout = Duration::from_secs(5);
    let queue = Arc::new(DeviceQueue::new_for_test(IoDomain::Unknown));
    queue.enable(IoLimits::new(1, TRANSFER).unwrap()).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let mut workers = Vec::new();

    for ticket in 0..=WAITERS {
        let (release_tx, release_rx) = mpsc::channel();
        let (class, op) = match ticket {
            0 => (Class::Other, IoOp::Read),
            1..=PER_LANE => (Class::Block, IoOp::DurableWrite),
            _ => (Class::Nfs, IoOp::Read),
        };
        let queue_for_worker = Arc::clone(&queue);
        let started = started_tx.clone();
        let worker = thread::spawn(move || {
            owner::with_class(class, || {
                queue_for_worker.run(op, TRANSFER, None, || {
                    started.send(ticket).unwrap();
                    release_rx.recv_timeout(timeout).unwrap();
                    Ok(TRANSFER)
                })
            })
            .unwrap()
        });
        workers.push((Some(release_tx), worker));
        if ticket == 0 {
            assert_eq!(started_rx.recv_timeout(timeout).unwrap(), 0);
        } else {
            let start = Instant::now();
            while queue.stats().unwrap().waiters != ticket {
                assert!(start.elapsed() < timeout, "waiter {ticket} did not queue");
                thread::yield_now();
            }
        }
    }

    workers[0].0.take().unwrap().send(()).unwrap();
    let mut order = Vec::new();
    for remaining in (0..WAITERS).rev() {
        let ticket = started_rx.recv_timeout(timeout).unwrap();
        order.push(ticket);
        let stats = queue.stats().unwrap();
        assert_eq!(
            (stats.inflight, stats.inflight_bytes, stats.waiters),
            (1, TRANSFER, remaining)
        );
        workers[ticket].0.take().unwrap().send(()).unwrap();
    }
    for (_, worker) in workers {
        assert_eq!(worker.join().unwrap(), TRANSFER);
    }

    let stats = queue.stats().unwrap();
    assert_eq!(
        (stats.inflight, stats.inflight_bytes, stats.waiters),
        (0, 0, 0)
    );
    assert_eq!(
        (
            stats.peak_inflight,
            stats.peak_inflight_bytes,
            stats.peak_waiters
        ),
        (1, TRANSFER, WAITERS)
    );
    for (class, op) in [(Class::Block, IoOp::DurableWrite), (Class::Nfs, IoOp::Read)] {
        let lane = stats.lane(class, op);
        let requests = PER_LANE as u64;
        assert_eq!(
            (lane.operations, lane.waited, lane.wakeups, lane.reparks),
            (requests, requests, requests, 0)
        );
        assert_eq!(lane.completed_bytes, requests * TRANSFER as u64);
    }
    let expected_order: Vec<_> = (1..=PER_LANE)
        .flat_map(|ticket| [ticket, ticket + PER_LANE])
        .collect();
    assert_eq!(order, expected_order);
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
