use super::*;
use crate::journal::{
    approval::Decision,
    tests::{create_pool, reopen_pool},
};
use std::{sync::mpsc, thread};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u64),
    File(u64, u64),
    Object(u64, &'static str),
}

fn range(resource: Resource, start: u64, end: u64) -> [Access<Resource>; 1] {
    [Access {
        resource,
        start,
        end,
        write: true,
    }]
}

fn approve(work: Work<'_, u8>, project: impl FnOnce() -> Result<()>) -> Result<u64> {
    let Work::Mutation(byte, publication) = work else {
        panic!("expected mutation");
    };
    let mut encoded = [0; Decision::HEADER_BYTES + 1];
    encoded[Decision::HEADER_BYTES] = byte;
    let (_, record) = publication.approve(
        &mut encoded,
        |shard| shard.append(&[byte]),
        || Ok(23),
        |_, _| project(),
    )?;
    Ok(Decision::decode(&record)?.order)
}

#[test]
fn saturated_lanes_keep_mutations_queued_and_flush_waits_for_projection() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 8>::new(journal)?;
    let write = executor.register(range(Resource::Volume(7), 0, 1))?;
    let flush = executor.register(range(Resource::Volume(7), 0, u64::MAX))?;
    let later = executor.register(range(Resource::Volume(7), 1, 2))?;
    executor.barrier(flush, 0)?;
    executor.prepared(later, b'd')?;
    assert!(
        executor
            .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                unreachable!("flush must wait for the body that is still preparing")
            })?
            .is_none()
    );

    executor.prepared(write, b'a')?;
    let peer = executor.register(range(Resource::File(4, 11), 0, 4096))?;
    executor.prepared(peer, b'b')?;
    let checkpoint_writer = store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (first_started, first_projecting) = mpsc::channel();
        let (first_resume, first_release) = mpsc::channel();
        let executor = &executor;
        let first = scope.spawn(move || {
            executor.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, write);
                approve(work, || {
                    first_started.send(()).unwrap();
                    first_release.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            })
        });
        first_projecting
            .recv_timeout(Duration::from_secs(3))
            .unwrap();

        let (peer_published, peer_settling) = mpsc::channel();
        let (peer_resume, peer_release) = mpsc::channel();
        let second = scope.spawn(move || {
            executor.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, peer);
                let order = approve(work, || Ok(()))?;
                peer_published.send(()).unwrap();
                peer_release.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(order)
            })
        });
        peer_settling.recv_timeout(Duration::from_secs(3)).unwrap();

        let object = executor.register(range(Resource::Object(5, "key"), 0, 1))?;
        executor.prepared(object, b'c')?;
        let other_flush = executor.register(range(Resource::Volume(8), 0, u64::MAX))?;
        executor.barrier(other_flush, 0)?;
        let (receipt, outcome) = executor
            .dispatch(Duration::ZERO, |_, work| {
                assert!(matches!(work, Work::Barrier(0)));
                Ok(())
            })?
            .expect("independent flush does not need an approval lane");
        assert_eq!(receipt, other_flush);
        outcome?;
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("both physical lanes are occupied")
                })?
                .is_none()
        );

        peer_resume.send(()).unwrap();
        assert_eq!(second.join().unwrap()?.unwrap().1?, 2);
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("object should remain queued and dispatch on the recycled peer lane");
        assert_eq!(receipt, object);
        assert_eq!(result?, 3);
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("the first write has not published its read view")
                })?
                .is_none()
        );

        first_resume.send(()).unwrap();
        assert_eq!(first.join().unwrap()?.unwrap().1?, 1);
        let (receipt, result) = executor
            .dispatch(Duration::from_secs(1), |_, work| {
                assert!(matches!(work, Work::Barrier(0)));
                Ok(())
            })?
            .expect("the first write settled");
        assert_eq!(receipt, flush);
        result?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("a later write cannot pass its flush");
        assert_eq!(receipt, later);
        assert_eq!(result?, 4);
        Ok(())
    })?;
    checkpoint_writer.abort()?;
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |payload, _, decision| {
            let mut body = [0; 1];
            payload.read(&mut body)?;
            assert_eq!(&body, decision.mutation);
            recovered.push((decision.order, decision.epoch, decision.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(
        recovered,
        [(1, 23, b'a'), (2, 23, b'b'), (3, 23, b'c'), (4, 23, b'd')]
    );
    Ok(())
}

#[test]
fn epoch_is_checked_after_staging_and_uncertain_projection_fences_successors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 3>::new(journal)?;
    let resource = Resource::Volume(5);
    let stale = executor.register(range(resource, 0, 1))?;
    let uncertain = executor.register(range(resource, 0, 1))?;
    let successor = executor.register(range(resource, 0, 1))?;
    executor.prepared(stale, b'x')?;
    executor.prepared(uncertain, b'y')?;
    executor.barrier(successor, 0)?;

    let (receipt, result) = executor
        .dispatch(Duration::ZERO, |_, work| {
            let Work::Mutation(_, publication) = work else {
                unreachable!()
            };
            let staged = Cell::new(false);
            let mut encoded = [0; Decision::HEADER_BYTES + 1];
            publication.approve(
                &mut encoded,
                |shard| {
                    let append = shard.append(b"old owner")?;
                    staged.set(true);
                    Ok(append)
                },
                || {
                    assert!(staged.get());
                    Err(Error::Conflict("old epoch".into()))
                },
                |_, _| unreachable!("stale epoch must not reach publication"),
            )?;
            Ok(())
        })?
        .unwrap();
    assert_eq!(receipt, stale);
    assert!(matches!(result, Err(Error::Conflict(_))));

    let (receipt, result) = executor
        .dispatch(Duration::ZERO, |_, work| {
            approve(work, || {
                Err(Error::Conflict("projection interrupted".into()))
            })
        })?
        .unwrap();
    assert_eq!(receipt, uncertain);
    assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        executor.dispatch(Duration::ZERO, |_, _| -> Result<()> {
            unreachable!("a successor cannot observe an uncertain predecessor")
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |_, _, decision| {
            recovered.push((decision.order, decision.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(recovered, [(1, b'y')]);
    Ok(())
}

#[test]
fn enter_barrier_orders_conflicts_runs_disjoint_concurrently_and_blocks_successors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 8>::new(journal)?;

    // Reject non-canonical footprint before touching schedule state.
    assert!(matches!(
        executor.enter_barrier(range(Resource::Object(5, "bad"), 1, 1)),
        Err(Error::InvalidArgument(_))
    ));

    let key = Resource::Object(5, "target");
    let disjoint_key = Resource::Object(5, "disjoint");
    let pred = executor.register(range(key, 0, 1))?;

    thread::scope(|scope| -> Result<()> {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let executor_ref = &executor;
        let barrier_thread = scope.spawn(move || -> Result<()> {
            let guard = executor_ref.enter_barrier(range(key, 0, 1))?;
            entered_tx.send(guard.receipt()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            drop(guard);
            Ok(())
        });

        // Wait until the barrier thread has registered its conflicting receipt.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if executor.lock()?.active.count_ones() == 2 {
                break;
            }
            assert!(Instant::now() < deadline, "barrier did not register");
            thread::sleep(Duration::from_millis(1));
        }

        // A conflicting successor registered after the waiting barrier cannot leapfrog it.
        let succ = executor.register(range(key, 0, 1))?;
        executor.prepared(succ, b's')?;
        assert!(entered_rx.try_recv().is_err());
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("successor must wait behind waiting barrier and predecessor")
                })?
                .is_none()
        );

        // An independent barrier acquires immediately without taking a lane or worker,
        // and runs concurrently with both the waiting barrier and disjoint mutations.
        let independent_guard = executor.enter_barrier(range(disjoint_key, 0, 1))?;
        let independent_mut = executor.register(range(Resource::Object(5, "other"), 0, 1))?;
        executor.prepared(independent_mut, b'o')?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("disjoint mutation runs while barrier is waiting and another is held");
        assert_eq!(receipt, independent_mut);
        assert_eq!(result?, 1);
        drop(independent_guard);

        // Finishing the predecessor unblocks the waiting barrier.
        executor.prepared(pred, b'p')?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("predecessor dispatches");
        assert_eq!(receipt, pred);
        assert_eq!(result?, 2);

        let barrier_receipt = entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("barrier should activate after predecessor settles");
        assert!(barrier_receipt.sequence() > pred.sequence());
        assert!(barrier_receipt.sequence() < succ.sequence());

        // While the barrier guard is held, conflicting successors remain blocked
        // while non-conflicting mutations continue to dispatch.
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("conflicting successor must wait until BarrierGuard drops")
                })?
                .is_none()
        );
        let concurrent = executor.register(range(disjoint_key, 0, 1))?;
        executor.prepared(concurrent, b'c')?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("non-conflicting mutation runs concurrently with held BarrierGuard");
        assert_eq!(receipt, concurrent);
        assert_eq!(result?, 3);

        // Dropping the BarrierGuard unblocks the conflicting successor.
        release_tx.send(()).unwrap();
        barrier_thread.join().unwrap()?;

        let (receipt, result) = executor
            .dispatch(Duration::from_secs(1), |_, work| approve(work, || Ok(())))?
            .expect("successor dispatches once BarrierGuard drops");
        assert_eq!(receipt, succ);
        assert_eq!(result?, 4);
        Ok(())
    })?;

    executor.close_admission()?;
    assert!(matches!(
        executor.enter_barrier(range(key, 0, 1)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(executor.is_closed_and_idle()?);
    Ok(())
}

#[test]
fn enter_barrier_wakes_and_cancels_cleanly_when_journal_fences_while_waiting() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 8>::new(journal)?;
    let resource = Resource::Volume(9);
    let uncertain = executor.register(range(resource, 0, 1))?;
    executor.prepared(uncertain, b'u')?;

    thread::scope(|scope| -> Result<()> {
        let (projecting_tx, projecting_rx) = mpsc::channel();
        let (fail_tx, fail_rx) = mpsc::channel();
        let executor_ref = &executor;
        let worker = scope.spawn(move || {
            executor_ref.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, uncertain);
                approve(work, || {
                    projecting_tx.send(()).unwrap();
                    fail_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    Err(Error::Conflict("projection failed".into()))
                })
            })
        });
        projecting_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let barrier_thread = scope.spawn(move || {
            executor_ref
                .enter_barrier(range(resource, 0, 1))
                .map(|guard| guard.receipt())
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if executor.lock()?.active.count_ones() == 2 {
                break;
            }
            assert!(Instant::now() < deadline, "barrier did not enter waiting");
            thread::sleep(Duration::from_millis(1));
        }

        let queued = executor.register(range(resource, 0, 1))?;
        executor.prepared(queued, b'q')?;

        // Fail projection to fence the journal while the barrier is waiting.
        fail_tx.send(()).unwrap();
        let (receipt, outcome) = worker.join().unwrap()?.unwrap();
        assert_eq!(receipt, uncertain);
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));

        // reject_undispatched cancels queued Prepared commands without panicking on BarrierWaiting.
        let mut rejected = Vec::new();
        executor.reject_undispatched(|decision| rejected.push(decision));
        assert_eq!(rejected, [b'q']);

        // Waiting barrier wakes cleanly, cancels its receipt, and returns OutcomeUnknown.
        assert!(matches!(
            barrier_thread.join().unwrap(),
            Err(Error::OutcomeUnknown(_))
        ));
        Ok(())
    })?;

    assert!(executor.is_closed_and_idle()?);
    assert!(matches!(
        executor.enter_barrier(range(resource, 0, 1)),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        executor.pending_status(),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn pending_status_tracks_lane_occupancy_across_approvals_and_checkpoints() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let max_lane = crate::journal::SLOTS as usize;
    assert_eq!(
        journal.pending_status()?,
        PendingStatus {
            lanes: [0, 0],
            total: 0,
            max_lane,
        }
    );

    let executor = Executor::<_, _, 8>::new(journal)?;
    assert!(executor.pending_status()?.is_empty());
    assert_eq!(executor.pending_status()?.max_occupied(), 0);

    let first = executor.register(range(Resource::File(1, 1), 0, 1))?;
    let second = executor.register(range(Resource::File(1, 2), 0, 1))?;
    let third = executor.register(range(Resource::File(1, 3), 0, 1))?;
    executor.prepared(first, b'1')?;
    executor.prepared(second, b'2')?;
    executor.prepared(third, b'3')?;

    // Occupy lane 0 during projection so the second mutation lands on lane 1.
    thread::scope(|scope| -> Result<()> {
        let (hold_tx, hold_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let executor_ref = &executor;
        let first_worker = scope.spawn(move || {
            executor_ref.dispatch(Duration::ZERO, |_, work| {
                approve(work, || {
                    hold_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            })
        });
        hold_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("second mutation uses lane 1")
            .1?;
        resume_tx.send(()).unwrap();
        first_worker.join().unwrap()?.unwrap().1?;
        Ok(())
    })?;

    executor
        .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
        .expect("third mutation uses lane 0")
        .1?;

    let status = executor.pending_status()?;
    assert_eq!(status.lanes, [2, 1]);
    assert_eq!(status.total, 3);
    assert_eq!(status.max_lane, max_lane);
    assert_eq!(status.max_occupied(), 2);
    assert!(!status.is_empty());

    let cut = executor.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    assert_eq!(cut.count(), 1);
    let after_one = executor.pending_status()?;
    assert_eq!(after_one.total, 2);
    assert_eq!(after_one.lanes[0] + after_one.lanes[1], 2);

    let cut = executor.checkpoint(4, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    assert_eq!(cut.count(), 2);
    assert_eq!(
        executor.pending_status()?,
        PendingStatus {
            lanes: [0, 0],
            total: 0,
            max_lane,
        }
    );
    Ok(())
}
