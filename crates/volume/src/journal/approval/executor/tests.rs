use super::*;
use crate::journal::{
    Shard,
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

fn approve_batch_bytes(
    work: Work<'_, u8>,
    mut validate: impl FnMut(u8) -> Result<u64>,
    mut project: impl FnMut(u8) -> Result<()>,
) -> BatchOutcomes<u64> {
    let Work::Mutations(items, publication) = work else {
        panic!("expected mutations");
    };
    let count = items.len();
    let mut receipts = [None; MAX_BATCH];
    let mut bytes = [0u8; MAX_BATCH];
    let mut outcomes: [Option<Result<u64>>; MAX_BATCH] = std::array::from_fn(|_| None);
    let mut encoded = [[0u8; Decision::HEADER_BYTES + 1]; MAX_BATCH];
    let mut payload_bytes = [[0u8; 1]; MAX_BATCH];
    let mut epochs = [0u64; MAX_BATCH];
    let mut survivors = [0usize; MAX_BATCH];
    let mut survivor_count = 0usize;

    for (idx, (receipt, byte)) in items.into_iter().enumerate() {
        receipts[idx] = Some(receipt);
        bytes[idx] = byte;
        match validate(byte) {
            Ok(epoch) => {
                encoded[survivor_count][Decision::HEADER_BYTES] = byte;
                payload_bytes[survivor_count][0] = byte;
                epochs[survivor_count] = epoch;
                survivors[survivor_count] = idx;
                survivor_count += 1;
            }
            Err(error) => {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    publication.fence();
                }
                outcomes[idx] = Some(Err(error));
            }
        }
    }

    if survivor_count != 0 && publication.healthy().is_ok() {
        let mut frame_refs: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut records = Vec::with_capacity(survivor_count);
        for ((s_idx, enc), (pay, fref)) in encoded[..survivor_count].iter_mut().enumerate().zip(
            payload_bytes[..survivor_count]
                .iter()
                .zip(frame_refs[..survivor_count].iter_mut()),
        ) {
            fref[0] = pay.as_slice();
            records.push(BatchRecord {
                batch_index: survivors[s_idx],
                epoch: epochs[s_idx],
                encoded: enc,
                descriptor: &[],
                frames: &fref[..],
            });
        }
        let commit =
            publication.commit_batch(&mut records, |s_idx, _, _| project(bytes[survivors[s_idx]]));
        drop(records);
        match commit {
            Ok((_, published)) => {
                for (s_idx, record) in published.iter().enumerate() {
                    let batch_idx = survivors[s_idx];
                    outcomes[batch_idx] = Some(Decision::decode(record).map(|d| d.order));
                }
            }
            Err(error) => {
                for &batch_idx in &survivors[..survivor_count] {
                    outcomes[batch_idx] = Some(Err(match &error {
                        Error::OutcomeUnknown(msg) => Error::OutcomeUnknown(msg.clone()),
                        Error::Conflict(msg) => Error::Conflict(msg.clone()),
                        other => Error::OutcomeUnknown(other.to_string()),
                    }));
                }
            }
        }
    }

    let mut out = BatchOutcomes::new();
    for idx in 0..count {
        out.push((
            receipts[idx].unwrap(),
            outcomes[idx]
                .take()
                .unwrap_or_else(|| Err(Error::OutcomeUnknown("missing batch outcome".into()))),
        ));
    }
    out
}

fn approve(work: Work<'_, u8>, mut project: impl FnMut() -> Result<()>) -> BatchOutcomes<u64> {
    approve_batch_bytes(work, |_| Ok(23), |_| project())
}

fn single_outcome<T>(batch: Option<BatchOutcomes<T>>) -> Option<(Receipt, Result<T>)> {
    let batch = batch?;
    assert_eq!(batch.len(), 1);
    batch.into_iter().next()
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
            .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                unreachable!("flush must wait for the body that is still preparing")
            })?
            .is_none()
    );

    executor.prepared(write, b'a')?;
    let checkpoint_writer = store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (first_started, first_projecting) = mpsc::channel();
        let (first_resume, first_release) = mpsc::channel();
        let executor = &executor;
        let first = scope.spawn(move || {
            executor.dispatch_batch(Duration::ZERO, |work| {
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

        // Register peer after lane 0 is occupied so peer executes on lane 1.
        let peer = executor.register(range(Resource::File(4, 11), 0, 4096))?;
        executor.prepared(peer, b'b')?;
        let (peer_published, peer_settling) = mpsc::channel();
        let (peer_resume, peer_release) = mpsc::channel();
        let second = scope.spawn(move || {
            executor.dispatch_batch(Duration::ZERO, |work| {
                let outcomes = approve(work, || Ok(()));
                peer_published.send(()).unwrap();
                peer_release.recv_timeout(Duration::from_secs(3)).unwrap();
                outcomes
            })
        });
        peer_settling.recv_timeout(Duration::from_secs(3)).unwrap();

        let object = executor.register(range(Resource::Object(5, "key"), 0, 1))?;
        executor.prepared(object, b'c')?;
        let other_flush = executor.register(range(Resource::Volume(8), 0, u64::MAX))?;
        executor.barrier(other_flush, 0)?;
        let (receipt, outcome) =
            single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
                let Work::Barrier(receipt, 0) = work else {
                    panic!("expected barrier");
                };
                BatchOutcomes::single((receipt, Ok(())))
            })?)
            .expect("independent flush does not need an approval lane");
        assert_eq!(receipt, other_flush);
        outcome?;
        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                    unreachable!("both physical lanes are occupied")
                })?
                .is_none()
        );

        peer_resume.send(()).unwrap();
        let (peer_receipt, peer_order) = single_outcome(second.join().unwrap()?).unwrap();
        assert_eq!(peer_receipt, peer);
        assert_eq!(peer_order?, 2);
        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
        )
        .expect("object should remain queued and dispatch on the recycled peer lane");
        assert_eq!(receipt, object);
        assert_eq!(result?, 3);
        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                    unreachable!("the first write has not published its read view")
                })?
                .is_none()
        );

        first_resume.send(()).unwrap();
        let (first_receipt, first_order) = single_outcome(first.join().unwrap()?).unwrap();
        assert_eq!(first_receipt, write);
        assert_eq!(first_order?, 1);
        let (receipt, result) =
            single_outcome(executor.dispatch_batch(Duration::from_secs(1), |work| {
                let Work::Barrier(receipt, 0) = work else {
                    panic!("expected flush barrier");
                };
                BatchOutcomes::single((receipt, Ok(())))
            })?)
            .expect("the first write settled");
        assert_eq!(receipt, flush);
        result?;
        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
        )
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
fn batch_dispatch_rejects_stale_item_without_failing_survivors() -> Result<()> {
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
    let r1 = executor.register(range(Resource::Volume(1), 0, 1))?;
    let r2 = executor.register(range(Resource::Volume(2), 0, 1))?;
    let r3 = executor.register(range(Resource::Volume(3), 0, 1))?;
    let r4 = executor.register(range(Resource::Volume(4), 0, 1))?;
    executor.prepared(r1, b'1')?;
    executor.prepared(r2, b'2')?; // fails validate_epoch!
    executor.prepared(r3, b'3')?;
    executor.prepared(r4, b'4')?;

    let outcomes = executor
        .dispatch_batch(Duration::ZERO, |work| {
            approve_batch_bytes(
                work,
                |byte| {
                    if byte == b'2' {
                        Err(Error::Conflict("stale epoch on item 2".into()))
                    } else {
                        Ok(42)
                    }
                },
                |_| Ok(()),
            )
        })?
        .expect("4-item batch dispatched");
    assert_eq!(outcomes.len(), 4);
    assert_eq!(outcomes[0].0, r1);
    assert_eq!(outcomes[0].1.as_ref().unwrap(), &1);
    assert_eq!(outcomes[1].0, r2);
    assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
    assert_eq!(outcomes[2].0, r3);
    assert_eq!(outcomes[2].1.as_ref().unwrap(), &2);
    assert_eq!(outcomes[3].0, r4);
    assert_eq!(outcomes[3].1.as_ref().unwrap(), &3);

    // Only 3 durable records landed on lane 0, with zero holes.
    assert_eq!(executor.pending_status()?.lanes, [3, 0]);
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |payload, record, decision| {
            let mut body = [0; 1];
            payload.read(&mut body)?;
            assert_eq!(&body, decision.mutation);
            recovered.push((
                record.sequence(),
                record.batch_start(),
                record.batch_len(),
                decision.order,
                decision.epoch,
                decision.mutation[0],
            ));
            Ok(())
        },
    )?;
    assert_eq!(
        recovered,
        [
            (1, 1, 3, 1, 42, b'1'),
            (2, 1, 3, 2, 42, b'3'),
            (3, 1, 3, 3, 42, b'4'),
        ]
    );
    Ok(())
}

#[test]
fn batch_proof_failure_fences_journal_and_preserves_phase1_errors() -> Result<()> {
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
    let r1 = executor.register(range(Resource::Volume(1), 0, 1))?;
    let r2 = executor.register(range(Resource::Volume(2), 0, 1))?;
    let r3 = executor.register(range(Resource::Volume(3), 0, 1))?;
    let successor = executor.register(range(Resource::Volume(1), 0, 1))?;
    executor.prepared(r1, b'a')?;
    executor.prepared(r2, b'b')?; // fails Phase-1 validate_epoch
    executor.prepared(r3, b'c')?;
    executor.prepared(successor, b's')?;

    executor.inject_proof_write_failure(0);
    let outcomes = executor
        .dispatch_batch(Duration::ZERO, |work| {
            approve_batch_bytes(
                work,
                |byte| {
                    if byte == b'b' {
                        Err(Error::Conflict("phase 1 stale".into()))
                    } else {
                        Ok(9)
                    }
                },
                |_| unreachable!("proof write failed before projection"),
            )
        })?
        .expect("batch settled");
    assert_eq!(outcomes.len(), 3);
    assert!(matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
    assert!(matches!(outcomes[2].1, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        executor.dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
            unreachable!("fenced executor")
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    let mut rejected = Vec::new();
    executor.reject_undispatched(|byte| rejected.push(byte));
    assert_eq!(rejected, [b's']);
    assert!(executor.is_closed_and_idle()?);
    Ok(())
}

#[test]
fn uncertain_projection_fences_successors() -> Result<()> {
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

    let (receipt, result) = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
        approve_batch_bytes(
            work,
            |_| Err(Error::Conflict("old epoch".into())),
            |_| unreachable!("stale epoch must not reach projection"),
        )
    })?)
    .unwrap();
    assert_eq!(receipt, stale);
    assert!(matches!(result, Err(Error::Conflict(_))));

    let (receipt, result) = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
        approve(work, || {
            Err(Error::Conflict("projection interrupted".into()))
        })
    })?)
    .unwrap();
    assert_eq!(receipt, uncertain);
    assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        executor.dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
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

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if executor.lock()?.active.count_ones() == 2 {
                break;
            }
            assert!(Instant::now() < deadline, "barrier did not register");
            thread::sleep(Duration::from_millis(1));
        }

        let succ = executor.register(range(key, 0, 1))?;
        executor.prepared(succ, b's')?;
        assert!(entered_rx.try_recv().is_err());
        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                    unreachable!("successor must wait behind waiting barrier and predecessor")
                })?
                .is_none()
        );

        let independent_guard = executor.enter_barrier(range(disjoint_key, 0, 1))?;
        let independent_mut = executor.register(range(Resource::Object(5, "other"), 0, 1))?;
        executor.prepared(independent_mut, b'o')?;
        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
        )
        .expect("disjoint mutation runs while barrier is waiting and another is held");
        assert_eq!(receipt, independent_mut);
        assert_eq!(result?, 1);
        drop(independent_guard);

        executor.prepared(pred, b'p')?;
        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
        )
        .expect("predecessor dispatches");
        assert_eq!(receipt, pred);
        assert_eq!(result?, 2);

        let barrier_receipt = entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("barrier should activate after predecessor settles");
        assert!(barrier_receipt.sequence() > pred.sequence());
        assert!(barrier_receipt.sequence() < succ.sequence());

        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                    unreachable!("conflicting successor must wait until BarrierGuard drops")
                })?
                .is_none()
        );
        let concurrent = executor.register(range(disjoint_key, 0, 1))?;
        executor.prepared(concurrent, b'c')?;
        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
        )
        .expect("non-conflicting mutation runs concurrently with held BarrierGuard");
        assert_eq!(receipt, concurrent);
        assert_eq!(result?, 3);

        release_tx.send(()).unwrap();
        barrier_thread.join().unwrap()?;

        let (receipt, result) = single_outcome(
            executor.dispatch_batch(Duration::from_secs(1), |work| approve(work, || Ok(())))?,
        )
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
            executor_ref.dispatch_batch(Duration::ZERO, |work| {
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

        fail_tx.send(()).unwrap();
        let (receipt, outcome) = single_outcome(worker.join().unwrap()?).unwrap();
        assert_eq!(receipt, uncertain);
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));

        let mut rejected = Vec::new();
        executor.reject_undispatched(|decision| rejected.push(decision));
        assert_eq!(rejected, [b'q']);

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
    executor.prepared(first, b'1')?;

    // Occupy lane 0 during projection, then submit second so it lands on lane 1.
    thread::scope(|scope| -> Result<()> {
        let (hold_tx, hold_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let executor_ref = &executor;
        let first_worker = scope.spawn(move || {
            executor_ref.dispatch_batch(Duration::ZERO, |work| {
                approve(work, || {
                    hold_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            })
        });
        hold_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let second = executor.register(range(Resource::File(1, 2), 0, 1))?;
        executor.prepared(second, b'2')?;
        single_outcome(executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?)
            .expect("second mutation uses lane 1")
            .1?;
        resume_tx.send(()).unwrap();
        single_outcome(first_worker.join().unwrap()?).unwrap().1?;
        Ok(())
    })?;

    let third = executor.register(range(Resource::File(1, 3), 0, 1))?;
    executor.prepared(third, b'3')?;
    single_outcome(executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?)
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
