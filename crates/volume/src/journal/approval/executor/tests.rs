#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::journal::{
    Shard,
    approval::Decision,
    tests::{create_pool, reopen_pool},
};
use std::{sync::mpsc, thread, time::Instant};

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
        panic!("expected mutations")
    };
    let count = items.len();
    let (mut receipts, mut bytes) = ([None; MAX_BATCH], [0u8; MAX_BATCH]);
    let mut outcomes: [Option<Result<u64>>; MAX_BATCH] = std::array::from_fn(|_| None);
    let (mut encoded, mut payload_bytes, mut epochs, mut survivors, mut scount) = (
        [[0u8; Decision::HEADER_BYTES + 1]; MAX_BATCH],
        [[0u8; 1]; MAX_BATCH],
        [0u64; MAX_BATCH],
        [0usize; MAX_BATCH],
        0usize,
    );

    for (idx, (receipt, byte)) in items.into_iter().enumerate() {
        (receipts[idx], bytes[idx]) = (Some(receipt), byte);
        match validate(byte) {
            Ok(epoch) => {
                encoded[scount][Decision::HEADER_BYTES] = byte;
                payload_bytes[scount][0] = byte;
                epochs[scount] = epoch;
                survivors[scount] = idx;
                scount += 1;
            }
            Err(error) => {
                if crate::fault::must_fence(&error, crate::fault::WritePhase::Admission) {
                    publication.fence();
                }
                outcomes[idx] = Some(Err(error));
            }
        }
    }
    if scount != 0 && publication.healthy().is_ok() {
        let mut frame_refs: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut records = Vec::with_capacity(scount);
        for ((s_idx, enc), (pay, fref)) in encoded[..scount].iter_mut().enumerate().zip(
            payload_bytes[..scount]
                .iter()
                .zip(frame_refs[..scount].iter_mut()),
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
                for (s_idx, rec) in published.iter().enumerate() {
                    outcomes[survivors[s_idx]] = Some(Decision::decode(rec).map(|d| d.order));
                }
            }
            Err(err) => {
                for &b_idx in &survivors[..scount] {
                    outcomes[b_idx] = Some(Err(match &err {
                        Error::OutcomeUnknown(m) => Error::OutcomeUnknown(m.clone()),
                        Error::Conflict(m) => Error::Conflict(m.clone()),
                        other => Error::OutcomeUnknown(other.to_string().into()),
                    }));
                }
            }
        }
    }
    let mut out = BatchOutcomes::new();
    for i in 0..count {
        out.push((
            receipts[i].unwrap(),
            outcomes[i]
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

type TestExecutor = Executor<[Access<Resource>; 1], u8, 8>;

fn open_executor(dir: &std::path::Path) -> Result<(std::sync::Arc<crate::Store>, TestExecutor)> {
    let store = create_pool(dir);
    let container = store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::create_embedded(container, store.clone(), 0)?,
            Shard::create_embedded(container, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    Ok((store, Executor::new(journal)?))
}

#[test]
fn batch_dispatch_rejects_stale_item_without_failing_survivors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, executor) = open_executor(dir.path())?;
    let regs = [1, 2, 3, 4].map(|v| executor.register(range(Resource::Volume(v), 0, 1)).unwrap());
    for (r, byte) in regs.into_iter().zip(*b"1234") {
        executor.prepared(r, byte)?;
    }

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
    assert_eq!(
        (outcomes[0].0, *outcomes[0].1.as_ref().unwrap()),
        (regs[0], 1)
    );
    assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
    assert_eq!(
        (
            outcomes[2].0,
            *outcomes[2].1.as_ref().unwrap(),
            outcomes[3].0,
            *outcomes[3].1.as_ref().unwrap()
        ),
        (regs[2], 2, regs[3], 3)
    );
    assert_eq!(executor.pending_status()?.lanes, [3, 0]);
    drop((executor, store));

    let store = reopen_pool(dir.path());
    let container = store.block_container();
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open_embedded(container, store.clone(), 0, true)?,
            Shard::open_embedded(container, store.clone(), 1, true)?,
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
            (3, 1, 3, 3, 42, b'4')
        ]
    );
    Ok(())
}

#[test]
fn executor_lanes_barriers_pending_status_and_fencing_invariants() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let (store, executor) = open_executor(dir.path())?;
        assert!(executor.pending_status()?.is_empty());
        let (write, flush, later) = (
            executor.register(range(Resource::Volume(7), 0, 1))?,
            executor.register(range(Resource::Volume(7), 0, u64::MAX))?,
            executor.register(range(Resource::Volume(7), 1, 2))?,
        );
        executor.barrier(flush, 0)?;
        executor.prepared(later, b'd')?;
        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() })?
                .is_none()
        );

        executor.prepared(write, b'a')?;
        let checkpoint_writer = store.begin_write()?;
        thread::scope(|scope| -> Result<()> {
            let ((first_started, first_projecting), (first_resume, first_release)) =
                (mpsc::channel(), mpsc::channel());
            let exec_ref = &executor;
            let first = scope.spawn(move || {
                exec_ref.dispatch_batch(Duration::ZERO, |w| {
                    approve(w, || {
                        first_started.send(()).unwrap();
                        first_release.recv_timeout(Duration::from_secs(3)).unwrap();
                        Ok(())
                    })
                })
            });
            first_projecting
                .recv_timeout(Duration::from_secs(3))
                .unwrap();

            let peer = executor.register(range(Resource::File(4, 11), 0, 4096))?;
            executor.prepared(peer, b'b')?;
            let ((peer_pub, peer_settling), (peer_resume, peer_release)) =
                (mpsc::channel(), mpsc::channel());
            let second = scope.spawn(move || {
                exec_ref.dispatch_batch(Duration::ZERO, |w| {
                    let o = approve(w, || Ok(()));
                    peer_pub.send(()).unwrap();
                    peer_release.recv_timeout(Duration::from_secs(3)).unwrap();
                    o
                })
            });
            peer_settling.recv_timeout(Duration::from_secs(3)).unwrap();

            let (object, other_flush) = (
                executor.register(range(Resource::Object(5, "key"), 0, 1))?,
                executor.register(range(Resource::Volume(8), 0, u64::MAX))?,
            );
            executor.prepared(object, b'c')?;
            executor.barrier(other_flush, 0)?;
            let (r, res) = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
                let Work::Barrier(r, 0) = work else { panic!() };
                BatchOutcomes::single((r, Ok(())))
            })?)
            .unwrap();
            assert!(
                r == other_flush
                    && res.is_ok()
                    && executor
                        .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> {
                            unreachable!()
                        })?
                        .is_none()
            );

            peer_resume.send(()).unwrap();
            assert_eq!(single_outcome(second.join().unwrap()?).unwrap().1?, 2);
            let (r, res) =
                single_outcome(executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?)
                    .unwrap();
            assert_eq!((r, res?), (object, 3));

            first_resume.send(()).unwrap();
            assert_eq!(single_outcome(first.join().unwrap()?).unwrap().1?, 1);
            let (r, res) =
                single_outcome(executor.dispatch_batch(Duration::from_secs(1), |work| {
                    let Work::Barrier(r, 0) = work else { panic!() };
                    BatchOutcomes::single((r, Ok(())))
                })?)
                .unwrap();
            assert!(r == flush && res.is_ok());
            let (r, res) =
                single_outcome(executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?)
                    .unwrap();
            assert_eq!((r, res?), (later, 4));
            Ok(())
        })?;
        checkpoint_writer.abort()?;

        let status = executor.pending_status()?;
        assert_eq!((status.total, status.lanes[0] + status.lanes[1]), (4, 4));
        assert_eq!(
            executor
                .checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?
                .count(),
            1
        );
        assert_eq!(executor.pending_status()?.total, 3);
        drop((executor, store));

        let store = reopen_pool(dir.path());
        let container = store.block_container();
        let mut recovered = Vec::new();
        ApprovalJournal::recover(
            [
                Shard::open_embedded(container, store.clone(), 0, true)?,
                Shard::open_embedded(container, store.clone(), 1, true)?,
            ],
            |_, _, d| {
                recovered.push((d.order, d.mutation[0]));
                Ok(())
            },
        )?;
        assert_eq!(recovered, [(2, b'b'), (3, b'c'), (4, b'd')]);
    }

    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        assert!(matches!(
            executor.enter_barrier(range(Resource::Object(5, "bad"), 1, 1)),
            Err(Error::InvalidArgument(_))
        ));
        let (key, disjoint) = (
            Resource::Object(5, "target"),
            Resource::Object(5, "disjoint"),
        );
        let pred = executor.register(range(key, 0, 1))?;
        thread::scope(|scope| -> Result<()> {
            let ((entered_tx, entered_rx), (release_tx, release_rx)) =
                (mpsc::channel(), mpsc::channel());
            let exec_ref = &executor;
            let barrier_t = scope.spawn(move || -> Result<()> {
                let guard = exec_ref.enter_barrier(range(key, 0, 1))?;
                entered_tx.send(guard.receipt()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(())
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            while executor.lock()?.active.count_ones() != 2 {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            let succ = executor.register(range(key, 0, 1))?;
            executor.prepared(succ, b's')?;
            assert!(entered_rx.try_recv().is_err());

            let indep_guard = executor.enter_barrier(range(disjoint, 0, 1))?;
            let indep_mut = executor.register(range(Resource::Object(5, "other"), 0, 1))?;
            executor.prepared(indep_mut, b'o')?;
            assert_eq!(
                single_outcome(executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?)
                    .unwrap()
                    .0,
                indep_mut
            );
            drop(indep_guard);

            executor.prepared(pred, b'p')?;
            assert_eq!(
                single_outcome(executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?)
                    .unwrap()
                    .0,
                pred
            );
            let barrier_r = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(
                barrier_r.sequence() > pred.sequence() && barrier_r.sequence() < succ.sequence()
            );
            assert!(
                executor
                    .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() })?
                    .is_none()
            );
            release_tx.send(()).unwrap();
            barrier_t.join().unwrap()?;
            assert_eq!(
                single_outcome(
                    executor.dispatch_batch(Duration::from_secs(1), |w| approve(w, || Ok(())))?
                )
                .unwrap()
                .0,
                succ
            );
            Ok(())
        })?;
        executor.close_admission()?;
        assert!(
            matches!(
                executor.enter_barrier(range(key, 0, 1)),
                Err(Error::ResourceExhausted(_))
            ) && executor.is_closed_and_idle()?
        );
    }

    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let regs = [
            executor.register(range(Resource::Volume(1), 0, 1))?,
            executor.register(range(Resource::Volume(2), 0, 1))?,
            executor.register(range(Resource::Volume(3), 0, 1))?,
            executor.register(range(Resource::Volume(1), 0, 1))?,
        ];
        for (r, b) in regs.into_iter().zip(*b"abcs") {
            executor.prepared(r, b)?;
        }
        executor.inject_proof_write_failure(0);
        let outcomes = executor
            .dispatch_batch(Duration::ZERO, |work| {
                approve_batch_bytes(
                    work,
                    |b| {
                        if b == b'b' {
                            Err(Error::Conflict("stale".into()))
                        } else {
                            Ok(9)
                        }
                    },
                    |_| unreachable!(),
                )
            })?
            .unwrap();
        assert!(
            matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_)))
                && matches!(outcomes[1].1, Err(Error::Conflict(_)))
                && matches!(outcomes[2].1, Err(Error::OutcomeUnknown(_)))
        );
        assert!(matches!(
            executor.dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() }),
            Err(Error::OutcomeUnknown(_))
        ));
        let mut rejected = Vec::new();
        executor.reject_undispatched(|b| rejected.push(b));
        assert!(rejected == *b"s" && executor.is_closed_and_idle()?);
    }

    let dir = tempfile::tempdir()?;
    let (store, executor) = open_executor(dir.path())?;
    let resource = Resource::Volume(9);
    let uncertain = executor.register(range(resource, 0, 1))?;
    executor.prepared(uncertain, b'u')?;
    thread::scope(|scope| -> Result<()> {
        let ((proj_tx, proj_rx), (fail_tx, fail_rx)) = (mpsc::channel(), mpsc::channel());
        let exec_ref = &executor;
        let worker = scope.spawn(move || {
            exec_ref.dispatch_batch(Duration::ZERO, |w| {
                approve(w, || {
                    proj_tx.send(()).unwrap();
                    fail_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    Err(Error::Conflict("projection failed".into()))
                })
            })
        });
        proj_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let barrier_t = scope.spawn(move || {
            exec_ref
                .enter_barrier(range(resource, 0, 1))
                .map(|g| g.receipt())
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while executor.lock()?.active.count_ones() != 2 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        let queued = executor.register(range(resource, 0, 1))?;
        executor.prepared(queued, b'q')?;
        fail_tx.send(()).unwrap();
        assert!(matches!(
            single_outcome(worker.join().unwrap()?).unwrap().1,
            Err(Error::OutcomeUnknown(_))
        ));
        let mut rejected = Vec::new();
        executor.reject_undispatched(|d| rejected.push(d));
        assert!(
            rejected == *b"q" && matches!(barrier_t.join().unwrap(), Err(Error::OutcomeUnknown(_)))
        );
        Ok(())
    })?;
    assert!(
        executor.is_closed_and_idle()?
            && matches!(executor.pending_status(), Err(Error::OutcomeUnknown(_)))
    );
    drop((executor, store));
    let store = reopen_pool(dir.path());
    let container = store.block_container();
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open_embedded(container, store.clone(), 0, true)?,
            Shard::open_embedded(container, store.clone(), 1, true)?,
        ],
        |_, _, d| {
            recovered.push((d.order, d.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(recovered, [(1, b'u')]);
    Ok(())
}

/// Dispatch one mutation whose worker optionally attempts a publication that the lane
/// rejects before any byte is written, then reports `reported` as the item outcome.
fn dispatch_failed_item(
    executor: &TestExecutor,
    attempt_publication: bool,
    reported: Error,
) -> Result<Result<u64>> {
    let receipt = executor.register(range(Resource::Volume(1), 0, 1))?;
    executor.prepared(receipt, b'x')?;
    let mut reported = Some(reported);
    let outcome = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
        let Work::Mutations(items, publication) = work else {
            panic!("expected mutations")
        };
        let (receipt, _) = items.into_iter().next().expect("one item");
        if attempt_publication {
            // A record shorter than the decision header is a definite lane rejection.
            let mut undersized = [0u8; 1];
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut undersized,
                descriptor: &[],
                frames: &[],
            }];
            let rejected = publication.commit_batch(&mut records, |_, _, _| Ok(()));
            assert!(matches!(rejected, Err(Error::InvalidArgument(_))));
        }
        BatchOutcomes::single((receipt, Err(reported.take().expect("reported once"))))
    })?)
    .expect("one item dispatched");
    Ok(outcome.1)
}

#[test]
fn worker_outcomes_fence_by_the_phase_their_publication_reached() -> Result<()> {
    // Admission: nothing was attempted, so only an indeterminate outcome fences.
    for definite in [
        Error::Conflict("stale epoch".into()),
        Error::Corruption("bad request state".into()),
        Error::Io(std::io::Error::other("read failed")),
        Error::backend_message("opaque"),
    ] {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let kind = definite.kind();
        let outcome = dispatch_failed_item(&executor, false, definite)?;
        assert_eq!(outcome.map_err(|e| e.kind()), Err(kind));
        assert!(executor.pending_status().is_ok(), "{kind:?} fenced");
    }
    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let outcome = dispatch_failed_item(&executor, false, Error::OutcomeUnknown("lost".into()))?;
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(
            executor.pending_status(),
            Err(Error::OutcomeUnknown(_))
        ));
    }

    // Staged: a publication was attempted, so I/O-class failures fence but a
    // definite rejection does not.
    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let outcome = dispatch_failed_item(
            &executor,
            true,
            Error::InvalidArgument("approval decision outside proof size bound".into()),
        )?;
        assert!(matches!(outcome, Err(Error::InvalidArgument(_))));
        assert!(executor.pending_status().is_ok());
    }
    for uncertain in [
        Error::Corruption("partial payload".into()),
        Error::Io(std::io::Error::other("payload write failed")),
        Error::backend_message("opaque"),
    ] {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let kind = uncertain.kind();
        let outcome = dispatch_failed_item(&executor, true, uncertain)?;
        // The executor fenced, so the attempted item becomes indeterminate.
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))), "{kind:?}");
        assert!(
            matches!(executor.pending_status(), Err(Error::OutcomeUnknown(_))),
            "{kind:?} did not fence"
        );
    }
    Ok(())
}

#[test]
fn item_phase_tracks_the_publication_handle() {
    use super::dispatch::item_phase;
    use crate::fault::WritePhase;

    assert_eq!(item_phase(true, true, true), WritePhase::Published);
    assert_eq!(item_phase(true, false, true), WritePhase::Staged);
    assert_eq!(item_phase(true, false, false), WritePhase::Admission);
    // Barriers never hold a publication handle.
    assert_eq!(item_phase(false, false, false), WritePhase::Admission);
}
