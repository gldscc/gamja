#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
use super::*;
use crate::{
    Limits,
    device::{FaultAction, FaultInjection},
    test_support::{create_store, open_store},
};
use std::{
    borrow::Cow,
    fs::OpenOptions,
    os::unix::ffi::OsStrExt,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn create_pool(root: &Path) -> Arc<Store> {
    create_store(root, "pool", 64 << 20, Limits::default())
}

pub(super) fn reopen_pool(root: &Path) -> Arc<Store> {
    open_store(root, "pool", Limits::default())
}

#[test]
fn segmented_binding_slot_validation_and_held_directory_open() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let (store, path, shard) = (
            create_pool(dir.path()),
            dir.path().join("unsupported"),
            DEVICES as u16,
        );
        let before = store.generation()?;
        assert!(matches!(
            Shard::create_segmented(&path, store.clone(), shard),
            Err(Error::InvalidArgument(_))
        ));
        assert!(
            !path.exists() && !Shard::has_binding(&store, shard)? && store.generation()? == before
        );
    }

    {
        let root = tempfile::tempdir()?;
        let (original, renamed) = (root.path().join("journal"), root.path().join("retained"));
        fs::create_dir(&original)?;
        fs::write(original.join("payload"), b"approved")?;
        std::os::unix::fs::symlink("payload", original.join("alias"))?;
        let mut directory = IoFile::new(File::open(&original)?);
        directory.restrict_members();
        fs::rename(&original, &renamed)?;
        fs::create_dir(&original)?;
        fs::write(original.join("payload"), b"replaced")?;

        let file = open_file(&original.join("payload"), false, &directory)?;
        let mut body = [0; 8];
        file.read_exact_at(&mut body, 0)?;
        assert_eq!(&body, b"approved");
        assert!(
            open_file(&original.join("alias"), false, &directory).is_err()
                && open_file(&original.join("new"), true, &directory).is_ok()
        );
        assert!(renamed.join("new").is_file() && !original.join("new").exists());
        #[cfg(target_os = "linux")]
        assert_eq!(
            directory.directory_path(&original).canonicalize()?,
            renamed.canonicalize()?
        );
    }

    const SHARDS: [u16; 2] = [2, 3];
    const ROOT_PATH: &[u8] = b"test/journal-pair/path";
    let bind =
        |tx: &mut Transaction<'_>, path: &Path| tx.put(ROOT_PATH, path.as_os_str().as_bytes());
    let measured = tempfile::tempdir()?;
    let (store, anchor) = (
        create_pool(measured.path()),
        measured.path().join("sidecar"),
    );
    let before = store.generation()?;
    let mut abandoned = None;
    assert!(matches!(
        Shard::create_segmented_pair_with_binding(&anchor, store.clone(), SHARDS, |tx, path| {
            abandoned = Some(path.to_owned());
            assert!(path.join("0/publication").is_file() && path.join("1/publication").is_file());
            bind(tx, path)?;
            Err(Error::Conflict("injected before binding".into()))
        }),
        Err(Error::Conflict(_))
    ));
    let abandoned = abandoned.unwrap();
    let sentinel = abandoned.join("keep");
    fs::write(&sentinel, b"unpublished sibling")?;
    assert!(
        store.generation()? == before
            && SHARDS
                .iter()
                .all(|&s| !Shard::has_binding(&store, s).unwrap())
            && store.get(ROOT_PATH)?.is_none()
    );
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(None)?;
        tx.abort()?;
    }
    let both = Shard::create_segmented_pair_with_binding(&anchor, store.clone(), SHARDS, bind)?;
    assert!(
        store.generation()? == before + 1
            && both.iter().all(|s| !s.has_pending().unwrap())
            && model::fs::read_bounded(&sentinel, 64)? == b"unpublished sibling"
    );
    let events = store.inner.group.lock().unwrap().io_events();
    assert!(events > 4);

    for (event, action, ambiguous, durable) in [
        (events - 3, FaultAction::FailAfter, false, false),
        (events - 2, FaultAction::FailBefore, true, false),
        (events, FaultAction::FailAfter, true, true),
    ] {
        let root = tempfile::tempdir()?;
        let (store, anchor) = (create_pool(root.path()), root.path().join("sidecar"));
        {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection { event, action }))?;
            tx.abort()?;
        }
        let mut unknown = None;
        let result = Shard::create_segmented_pair_with_binding(
            &anchor,
            store.clone(),
            SHARDS,
            |tx, path| {
                unknown = Some(path.to_owned());
                bind(tx, path)
            },
        );
        assert!(if ambiguous {
            matches!(result, Err(Error::OutcomeUnknown(_)))
        } else {
            matches!(result, Err(Error::Io(_)))
        });
        let unknown = unknown.unwrap();
        assert!(SHARDS.iter().all(|&id| {
            store.inner.journal.segments[usize::from(id)]
                .get()
                .is_none()
        }));
        drop(store);

        let store = reopen_pool(root.path());
        for id in SHARDS {
            assert_eq!(Shard::has_binding(&store, id)?, durable);
        }
        if durable {
            assert_eq!(
                store.get(ROOT_PATH)?.as_deref(),
                Some(unknown.as_os_str().as_bytes())
            );
            for (lane, id) in SHARDS.into_iter().enumerate() {
                assert!(
                    !Shard::open(&unknown.join(lane.to_string()), store.clone(), id)?
                        .has_pending()?
                );
            }
        } else {
            assert!(store.get(ROOT_PATH)?.is_none());
            let both =
                Shard::create_segmented_pair_with_binding(&anchor, store.clone(), SHARDS, bind)?;
            assert!(
                both.iter().all(|s| !s.has_pending().unwrap())
                    && store.get(ROOT_PATH)?.as_deref() != Some(unknown.as_os_str().as_bytes())
            );
        }
    }
    Ok(())
}

#[test]
fn journal_admission_borrowing_fairness_drain_and_fence_survival() -> Result<()> {
    use model::io::{Class, with_class};
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let (first, second) = (store.admit_journal()?, store.admit_journal()?);
        assert_eq!(
            store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
            Some(false)
        );
        thread::scope(|scope| -> Result<()> {
            let waiter =
                scope.spawn(|| store.wait_for_local_journal_capacity(Duration::from_secs(2)));
            let start = Instant::now();
            while store.activity().journal_waiters == 0 {
                assert!(start.elapsed() < Duration::from_secs(1));
                thread::yield_now();
            }
            drop(first);
            assert_eq!(waiter.join().unwrap()?, Some(true));
            Ok(())
        })?;
        drop(second);

        let file = tempfile::tempdir()?;
        let block = create_pool(file.path());
        assert!(block.limit_journal_slots(3).is_err());
        block.limit_journal_slots(1)?;
        let only = block.admit(Kind::Journal)?;
        assert!(matches!(
            block.admit(Kind::Journal),
            Err(Error::ResourceExhausted(_))
        ));
        drop(only);

        let node = store.create_node_journal_admission(0, Duration::ZERO)?;
        block.attach_node_journal_admission(node.clone())?;
        store.attach_node_journal_admission(node.clone())?;
        assert!(
            store.attach_node_journal_admission(node).is_err()
                && store
                    .wait_for_local_journal_capacity(Duration::from_millis(1))?
                    .is_none()
        );
        let (a, b) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
        assert!(block.admit(Kind::Journal).is_err());
        drop(b);
        let b = block.admit(Kind::Journal)?;
        assert!(store.admit(Kind::Journal).is_err());
        drop((a, b));
    }

    {
        let (first_dir, second_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let (first, second) = (
            create_pool(first_dir.path()),
            create_pool(second_dir.path()),
        );
        let node = first.create_node_journal_admission(4, Duration::from_secs(2))?;
        first.attach_node_journal_admission(node.clone())?;
        second.attach_node_journal_admission(node)?;
        let (retiring, active, before_wait) = (
            first.admit(Kind::Journal)?,
            second.admit(Kind::Journal)?,
            second.budget_stats().used_bytes,
        );
        thread::scope(|scope| -> Result<()> {
            let next = scope.spawn(|| second.admit(Kind::Journal));
            let deadline = Instant::now() + Duration::from_secs(1);
            while second.activity().journal_waiters != 1 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            let mut tx = first.begin_write()?;
            tx.inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            }))?;
            tx.put(b"fenced owner", b"unpublished")?;
            assert!(
                tx.commit().is_err()
                    && first.is_fenced()
                    && matches!(first.admit(Kind::Journal), Err(Error::OutcomeUnknown(_)))
            );
            drop(retiring);
            let admitted = next.join().unwrap()?;
            assert_eq!(second.budget_stats().used_bytes, before_wait);
            drop((admitted, active));
            Ok(())
        })?;
        second.drain(Duration::from_secs(1))?;
    }

    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shard");
        let store = create_store(
            dir.path(),
            "pool",
            64 << 20,
            Limits {
                max_write_waiters: 2,
                ..Limits::default()
            },
        );
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        let queue = store.create_node_journal_admission(2, Duration::from_secs(2))?;
        store.attach_node_journal_admission(queue)?;

        let (first, second) = (
            with_class(Class::S3, || store.admit(Kind::Journal))?,
            with_class(Class::S3, || store.admit(Kind::Journal))?,
        );
        thread::scope(|scope| -> Result<()> {
            let (out, received) = mpsc::channel();
            let workers: Vec<_> = [(1, Class::S3), (2, Class::Block)]
                .into_iter()
                .map(|(waiting, class)| {
                    let (out, ws) = (out.clone(), store.clone());
                    let h = scope.spawn(move || {
                        out.send((class, with_class(class, || ws.admit(Kind::Journal))))
                            .unwrap()
                    });
                    let until = Instant::now() + Duration::from_secs(1);
                    while store.activity().journal_waiters != waiting {
                        assert!(Instant::now() < until);
                        thread::yield_now();
                    }
                    h
                })
                .collect();
            let cow = store.begin_write()?;
            assert!(
                matches!(store.begin_write_wait(Duration::from_secs(1)), Err(Error::ResourceExhausted(ref r)) if r == "raw writer waiter limit reached")
            );
            cow.abort()?;
            store.transaction(|tx| tx.put(b"independent writer", b"value"))?;
            drop(first);
            let (c1, p1) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(c1, Class::Block);
            drop(p1?);
            let (c2, p2) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(c2, Class::S3);
            drop((p2?, second));
            for w in workers {
                w.join().unwrap();
            }
            assert_eq!(store.journal_queue_stats().peak_waiting, 2);
            Ok(())
        })?;

        thread::scope(|scope| -> Result<()> {
            let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
            let waiting = scope.spawn(|| shard.append(b"must not appear").map(|_| ()));
            let deadline = Instant::now() + Duration::from_secs(3);
            while store.activity().journal_waiters == 0 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            shard.fence();
            drop(first);
            assert!(matches!(
                waiting.join().unwrap(),
                Err(Error::OutcomeUnknown(_))
            ));
            drop(second);
            assert!(!path.join("payload-0000000000000000").exists());
            Ok(())
        })?;

        let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
        thread::scope(|scope| -> Result<()> {
            let waiter = scope.spawn(|| store.admit(Kind::Journal));
            let until = Instant::now() + Duration::from_secs(1);
            while store.activity().journal_waiters == 0 {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
            let drain = scope.spawn(|| store.drain(Duration::from_secs(1)));
            assert!(
                matches!(waiter.join().unwrap(), Err(Error::ResourceExhausted(ref r)) if r == "raw store is draining")
                    && !drain.is_finished()
            );
            drop((first, second));
            drain.join().unwrap()?;
            Ok(())
        })?;
        assert!(store.admit(Kind::Journal).is_err());
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    store.attach_node_journal_admission(
        store.create_node_journal_admission(2, Duration::from_millis(20))?,
    )?;
    let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
    let bytes = store.budget_stats().used_bytes;
    assert!(
        matches!(store.admit(Kind::Journal), Err(Error::ResourceExhausted(ref r)) if r == "journal append wait timed out")
            && store.budget_stats().used_bytes == bytes
    );
    drop((first, second));
    Ok(())
}

#[test]
fn independent_shards_payload_hashing_and_proof_coalescing_checks() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let a = Shard::create_segmented(&dir.path().join("a"), store.clone(), 0)?;
        let b = Arc::new(Shard::create_segmented(
            &dir.path().join("b"),
            store.clone(),
            1,
        )?);
        let generation = store.generation()?;
        let tx = store.begin_write()?;
        let held = a.append(b"still preparing")?;
        let (out, done) = mpsc::channel();
        let worker = thread::spawn({
            let active = b.clone();
            move || {
                out.send(
                    active
                        .append(&vec![5; 1 << 20])
                        .unwrap()
                        .publish(b"object b")
                        .unwrap(),
                )
                .unwrap()
            }
        });
        let result = done.recv_timeout(Duration::from_secs(3));
        drop(held);
        tx.abort()?;
        worker.join().unwrap();
        let published = result.expect("shard publication waited for independent writer");
        assert_eq!(
            (
                published.sequence(),
                published.payload_bytes(),
                store.generation()?
            ),
            (1, 1 << 20, generation)
        );
        let mut read = vec![0; 1 << 20];
        b.read_payload(published.extent(), &mut read)?;
        assert!(
            read.iter().all(|&v| v == 5)
                && store.budget_stats().peak_bytes <= store.limits().memory_bytes
        );
    }

    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let first = Shard::create_segmented(&dir.path().join("first"), store.clone(), 0)?;
        let preparing = Shard::create_segmented(&dir.path().join("preparing"), store.clone(), 1)?;
        let independent =
            Shard::create_segmented(&dir.path().join("independent"), store.clone(), 2)?;
        store.attach_node_journal_admission(
            store.create_node_journal_admission(0, Duration::ZERO)?,
        )?;
        let signaled = AtomicBool::new(false);
        let ((entered, hashing), (resume, released)) = (mpsc::channel(), mpsc::channel());
        let released = Mutex::new(released);
        thread::scope(|scope| -> Result<()> {
            let held = first.append(b"held append")?;
            let worker = scope.spawn(|| {
                let body = b"data to hash".as_slice();
                let parts = std::iter::once_with(|| {
                    if !signaled.swap(true, Ordering::Relaxed) {
                        entered.send(()).unwrap();
                        released
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(3))
                            .unwrap();
                    }
                    body
                });
                preparing
                    .append_parts_checked(parts, body.len() as u64)?
                    .publish(b"prepared")
            });
            hashing.recv_timeout(Duration::from_secs(2)).unwrap();
            let slots_during_hash = store.activity().journal_appends;
            let other = independent
                .append(b"available slot")
                .and_then(|a| a.publish(b"independent"));
            resume.send(()).unwrap();
            drop(held);
            let prepared = worker.join().unwrap()?;
            assert_eq!(
                (slots_during_hash, other?.sequence(), prepared.sequence()),
                (1, 1, 1)
            );
            Ok(())
        })?;
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let mut shard = Shard::create_segmented(&dir.path().join("journal"), store.clone(), 0)?;
    let prior = shard.append(&[])?.publish(b"first")?;
    let newest = shard.append(&[])?.publish(b"second")?;
    let sequence = newest.sequence();
    for (transfer, operations) in [(2 * PAGE_BYTES, 1), (PAGE_BYTES, 2)] {
        shard.io.log.isolate_queue_for_test(transfer)?;
        assert_eq!(shard.record(sequence, 0)?.unwrap().mutation(), b"second");
        let reads = shard.io.log.queue_stats().unwrap().by_op[crate::device::IoOp::Read as usize];
        assert_eq!(
            (reads.operations, reads.completed_bytes),
            (operations, 2 * HEADER)
        );
    }
    let [_, second] = offsets(sequence);
    let first_record = shard.record(prior.sequence(), 0)?.unwrap();
    let mut different = shard.record(sequence, 0)?.unwrap();
    shard.io.log.write_all_at(&first_record.encode()?, second)?;
    assert_eq!(
        shard
            .record(sequence, prior.sequence())?
            .unwrap()
            .mutation(),
        b"second"
    );
    different.mutation.to_mut()[0] ^= 1;
    shard.io.log.write_all_at(&different.encode()?, second)?;
    assert!(
        matches!(shard.record(sequence, prior.sequence()), Err(Error::Corruption(m)) if m == "conflicting journal approval copies")
    );
    shard.io.log.set_len(second + 1)?;
    assert!(
        matches!(shard.record(sequence, prior.sequence()), Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
    );
    Ok(())
}

#[test]
fn ring_recovery_torn_pages_gaps_rotation_and_empty_append_cut() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let (path, store) = (dir.path().join("shard"), create_pool(dir.path()));
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        assert!(matches!(
            Shard::create_segmented(&dir.path().join("dup"), store.clone(), 0),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Shard::open(&path, store.clone(), 0),
            Err(Error::Conflict(_))
        ));
        let first = shard.append(b"published")?.publish(b"m1")?;
        let (extent, tail) = (first.extent(), first.cut.tail);
        drop(first);
        let unfinished = shard.append(b"durable orphan")?;
        let seg_path = path.join("payload-0000000000000000");
        assert!(fs::metadata(&seg_path)?.len() > tail);
        drop(unfinished);
        shard.io.log.write_all_at(b"torn", offsets(1)[0])?;
        shard.io.log.sync_data()?;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        assert_eq!(fs::metadata(&seg_path)?.len(), tail);
        let mut read = [0; 9];
        shard.read_payload(extent, &mut read)?;
        assert_eq!(&read, b"published");
        shard.append(b"second")?.publish(b"m2")?;
        for off in offsets(1) {
            shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.io.log.sync_data()?;
        drop(shard);
        assert!(matches!(
            Shard::open(&path, store, 0),
            Err(Error::Corruption(_))
        ));

        let dir2 = tempfile::tempdir()?;
        let (path2, store2) = (dir2.path().join("missing-pay"), create_pool(dir2.path()));
        Shard::create_segmented(&path2, store2.clone(), 0)?
            .append(b"published")?
            .publish(b"m")?;
        drop(store2);
        let seg = OpenOptions::new()
            .write(true)
            .open(path2.join("payload-0000000000000000"))?;
        seg.set_len(PAGE_BYTES as u64)?;
        seg.sync_all()?;
        drop(seg);
        assert!(matches!(
            Shard::open(&path2, reopen_pool(dir2.path()), 0),
            Err(Error::Corruption(_))
        ));
    }

    {
        let dir = tempfile::tempdir()?;
        let (path, store) = (dir.path().join("ring"), create_pool(dir.path()));
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        assert_eq!(&page_at(&shard.io.log, 0)?[..8], LOG_MAGIC);
        let (small, large) = (vec![7; 64], vec![8; MAX_MUTATION_BYTES]);
        shard.append(b"first")?.publish(&small)?;
        shard.append(b"second")?.publish(&large)?;
        shard
            .io
            .log
            .write_all_at(&[0xFD; PAGE_BYTES], offsets(1)[0])?;
        shard
            .io
            .log
            .write_all_at(&[0xFD; PAGE_BYTES], offsets(2)[1])?;
        shard.io.log.sync_all()?;
        drop(shard.append(b"unapproved")?);
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        assert!(
            shard.state()?.committed.sequence == 2
                && shard.record(2, 0)?.unwrap().mutation() == large
        );
        for _ in 2..SLOTS {
            shard.append(b"fill")?.publish(&small)?;
        }
        let (start, committed) = {
            let s = shard.state()?;
            (s.checkpointed, s.committed)
        };
        store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
        shard.state()?.checkpointed = committed;
        assert_eq!(
            shard.append(b"wrap")?.publish(&large)?.sequence(),
            SLOTS + 1
        );
        drop((shard, store));

        let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
        assert!(
            shard.state()?.committed.sequence == SLOTS + 1
                && shard.record(SLOTS + 1, SLOTS)?.unwrap().mutation() == large
        );
    }

    {
        let dir = tempfile::tempdir()?;
        let (store, path) = (create_pool(dir.path()), dir.path().join("segmented"));
        let shard = Shard::create_segmented(&path, store.clone(), 2)?;
        let data = vec![43; 1 << 20];
        let mut last = None;
        for _ in 0..crate::SEGMENT_BYTES / (1 << 20) {
            let entry = shard.append(&data)?.publish(b"object")?;
            last = Some(shard.segment_address(entry.extent(), 0, data.len())?);
        }
        let last = last.unwrap();
        assert!(
            last.segment == 1
                && matches!(shard.append(&data[256..]), Err(Error::ResourceExhausted(_)))
        );
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 2)?;
        let mut out = vec![0; data.len()];
        store.snapshot()?.read_bytes(last, &mut out)?;
        assert_eq!(out, data);
        let (start, committed) = {
            let s = shard.state()?;
            (s.checkpointed, s.committed)
        };
        store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
        shard.state()?.checkpointed = committed;
        drop(shard.append(&data[..325])?);
        let committed_length = fs::metadata(path.join("payload-0000000000000001"))?.len() - HEADER;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 2)?;
        assert_eq!(
            fs::metadata(path.join("payload-0000000000000001"))?.len(),
            committed_length
        );
        let entry = shard.append(&data[..325])?.publish(b"resumed")?;
        let addr = shard.segment_address(entry.extent(), 0, 325)?;
        assert_eq!(
            (addr.segment, u64::from(addr.offset)),
            (1, committed_length)
        );
    }

    let dir = tempfile::tempdir()?;
    let (path, store) = (dir.path().join("empty"), create_pool(dir.path()));
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let first_record = shard.append(b"body")?.publish(b"old")?;
    let first = shard.io.segments.append_file(HEADER)?;
    first.set_len(crate::SEGMENT_BYTES)?;
    first.sync_data()?;
    store.transaction(|tx| {
        shard.identity.put_cursor(
            tx,
            Cursor {
                sequence: first_record.sequence(),
                tail: crate::SEGMENT_BYTES,
            },
        )
    })?;
    drop((first, first_record, shard, store));

    let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    let empty = shard.append(&[])?.publish(b"admin")?;
    let next = path.join("payload-0000000000000001");
    assert!((empty.sequence(), empty.payload_bytes()) == (2, 0) && !next.exists());
    shard.io.log.write_all_at(b"torn", offsets(2)[0])?;
    shard.io.log.sync_data()?;
    drop((empty, shard));

    let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    let tail = crate::SEGMENT_BYTES + HEADER;
    assert!(shard.state()?.committed.tail == tail && !next.exists());
    let data = shard.append(b"data")?.publish(b"next")?;
    assert_eq!(
        (data.extent().offset, fs::metadata(next)?.len()),
        (tail, 2 * HEADER)
    );
    Ok(())
}

#[test]
fn batch_publish_uses_single_proof_barrier_and_wraps_ring_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (path, store) = (dir.path().join("batch"), create_pool(dir.path()));
    let mut shard = Shard::create_segmented(&path, store.clone(), 0)?;
    for _ in 0..SLOTS - 2 {
        shard.append(&[])?.publish(b"seed")?;
    }
    let (start, committed) = {
        let s = shard.state()?;
        (s.checkpointed, s.committed)
    };
    store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
    shard.state()?.checkpointed = committed;

    shard.io.log.isolate_queue_for_test(16 * PAGE_BYTES)?;
    let (mut m0, mut m1, mut m2, mut m3) = (*b"m0", *b"m1", *b"m2", *b"m3");
    let (b0, b2, b3) = ([1u8; 13], [2u8; PAGE_BYTES + 7], [3u8; 5]);
    let (f0, f2, f3) = ([b0.as_slice()], [b2.as_slice()], [b3.as_slice()]);
    let mut items = [
        BatchPayload {
            encoded: &mut m0,
            descriptor: &[],
            frames: &f0,
        },
        BatchPayload {
            encoded: &mut m1,
            descriptor: &[],
            frames: &[],
        },
        BatchPayload {
            encoded: &mut m2,
            descriptor: &[],
            frames: &f2,
        },
        BatchPayload {
            encoded: &mut m3,
            descriptor: &[],
            frames: &f3,
        },
    ];
    let published = shard.publish_batch(&mut items, |_| Ok(()))?;
    assert_eq!(published.len(), 4);
    for (idx, record) in published.iter().enumerate() {
        assert_eq!(
            (
                record.sequence(),
                record.batch_start(),
                record.batch_len(),
                record.extent().offset % HEADER
            ),
            (SLOTS - 1 + idx as u64, SLOTS - 1, 4, 0)
        );
    }
    let stats = shard.io.log.queue_stats().unwrap();
    assert_eq!(
        stats.by_op[crate::device::IoOp::Flush as usize].operations
            + stats.by_op[crate::device::IoOp::DurableWrite as usize].operations,
        1
    );
    drop((published, shard, store));

    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    assert_eq!(reopened.state()?.committed.sequence, SLOTS + 2);
    let (mut r0, mut r2, mut r3) = ([0u8; 13], [0u8; PAGE_BYTES + 7], [0u8; 5]);
    reopened.read_payload(
        reopened.record(SLOTS - 1, SLOTS - 2)?.unwrap().extent(),
        &mut r0,
    )?;
    assert_eq!(
        reopened.record(SLOTS, SLOTS - 2)?.unwrap().payload_bytes(),
        0
    );
    reopened.read_payload(
        reopened.record(SLOTS + 1, SLOTS - 2)?.unwrap().extent(),
        &mut r2,
    )?;
    reopened.read_payload(
        reopened.record(SLOTS + 2, SLOTS - 2)?.unwrap().extent(),
        &mut r3,
    )?;
    assert!((r0, r2, r3) == (b0, b2, b3));
    Ok(())
}

#[test]
fn torn_tail_batch_truncates_cleanly_while_mid_gap_fails_closed() -> Result<()> {
    for missing_seq in [2u64, 3, 4] {
        let dir = tempfile::tempdir()?;
        let (path, store) = (dir.path().join("torn-tail"), create_pool(dir.path()));
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        let committed_tail = shard.append(b"committed-1")?.publish(b"c1")?.cut.tail;
        let (mut m2, mut m3, mut m4) = (*b"m2", *b"m3", *b"m4");
        let (f2, f3, f4) = (
            [b"pay2".as_slice()],
            [b"pay3".as_slice()],
            [b"pay4".as_slice()],
        );
        let mut batch = [
            BatchPayload {
                encoded: &mut m2,
                descriptor: &[],
                frames: &f2,
            },
            BatchPayload {
                encoded: &mut m3,
                descriptor: &[],
                frames: &f3,
            },
            BatchPayload {
                encoded: &mut m4,
                descriptor: &[],
                frames: &f4,
            },
        ];
        shard.publish_batch(&mut batch, |_| Ok(()))?;
        for off in offsets(missing_seq) {
            shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.io.log.sync_data()?;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        let c = shard.state()?.committed;
        assert_eq!((c.sequence, c.tail), (1, committed_tail));
        assert_eq!(shard.append(b"fresh-2")?.publish(b"f2")?.sequence(), 2);
        drop((shard, store));
        let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
        let seq = shard.state()?.committed.sequence;
        assert_eq!(
            (seq, shard.record(2, 0)?.unwrap().mutation()),
            (2, b"f2".as_slice())
        );
    }

    let dir = tempfile::tempdir()?;
    let (path, store) = (dir.path().join("mid-gap"), create_pool(dir.path()));
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let (mut m1, mut m2) = (*b"m1", *b"m2");
    let (f1, f2) = ([b"p1".as_slice()], [b"p2".as_slice()]);
    shard.publish_batch(
        &mut [
            BatchPayload {
                encoded: &mut m1,
                descriptor: &[],
                frames: &f1,
            },
            BatchPayload {
                encoded: &mut m2,
                descriptor: &[],
                frames: &f2,
            },
        ],
        |_| Ok(()),
    )?;
    shard.append(b"p3")?.publish(b"m3")?;
    for off in offsets(2) {
        shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
    }
    shard.io.log.sync_data()?;
    drop((shard, store));
    assert!(matches!(
        Shard::open(&path, reopen_pool(dir.path()), 0),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn zero_copy_batch_commit_borrowed_write_and_owned_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (path, store) = (dir.path().join("zero-copy-batch"), create_pool(dir.path()));
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let (mut m_a, mut m_b) = (*b"alpha-mutation-payload", *b"beta-mutation-payload");
    let (ptr_a, ptr_b) = (m_a.as_ptr(), m_b.as_ptr());
    let borrowed_a = RecordData {
        incarnation: shard.identity.incarnation,
        offset: HEADER,
        bytes: 0,
        payload_hash: *blake3::hash(b"").as_bytes(),
        mutation: Cow::Borrowed(&m_a),
        batch_start: 1,
        batch_len: 2,
        cut: format::Cursor {
            sequence: 1,
            tail: HEADER,
        },
    };
    let borrowed_b = RecordData {
        cut: format::Cursor {
            sequence: 2,
            tail: HEADER,
        },
        mutation: Cow::Borrowed(&m_b),
        ..borrowed_a
    };
    assert!(
        matches!(borrowed_a.mutation, Cow::Borrowed(_))
            && borrowed_a.mutation().as_ptr() == ptr_a
            && borrowed_b.mutation().as_ptr() == ptr_b
    );
    let decoded_a = Record::decode(&borrowed_a.encode()?, shard.identity)?.expect("valid record");
    assert!(
        matches!(decoded_a.mutation, Cow::Owned(_))
            && (
                decoded_a.mutation(),
                decoded_a.sequence(),
                decoded_a.batch_start(),
                decoded_a.batch_len()
            ) == (&m_a, 1, 1, 2)
    );

    let (p_a, p_b) = ([b"pay-alpha".as_slice()], [b"pay-beta".as_slice()]);
    let published = shard.publish_batch(
        &mut [
            BatchPayload {
                encoded: &mut m_a,
                descriptor: &[],
                frames: &p_a,
            },
            BatchPayload {
                encoded: &mut m_b,
                descriptor: &[],
                frames: &p_b,
            },
        ],
        |_| Ok(()),
    )?;
    assert_eq!(
        (
            published.len(),
            published[0].mutation(),
            published[1].mutation()
        ),
        (
            2,
            b"alpha-mutation-payload".as_slice(),
            b"beta-mutation-payload".as_slice()
        )
    );
    drop((published, shard, store));

    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    assert_eq!(reopened.state()?.committed.sequence, 2);
    let (r1, r2) = (
        reopened.record(1, 0)?.unwrap(),
        reopened.record(2, 0)?.unwrap(),
    );
    assert!(
        matches!(r1.mutation, Cow::Owned(_))
            && matches!(r2.mutation, Cow::Owned(_))
            && (r1.mutation(), r2.mutation())
                == (
                    b"alpha-mutation-payload".as_slice(),
                    b"beta-mutation-payload".as_slice()
                )
    );
    let (mut out_a, mut out_b) = ([0u8; 9], [0u8; 8]);
    reopened.read_payload(r1.extent(), &mut out_a)?;
    reopened.read_payload(r2.extent(), &mut out_b)?;
    assert!(&out_a == b"pay-alpha" && &out_b == b"pay-beta");
    Ok(())
}

#[test]
fn shard_state_and_writer_poison_fail_closed_with_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard1 = Arc::new(Shard::create_segmented(
        &dir.path().join("poison-state"),
        create_pool(dir.path()),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard1);
            move || {
                let _g = s.sync.state.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard1.sync.state.is_poisoned()
            && matches!(shard1.has_pending(), Err(Error::OutcomeUnknown(_)))
            && shard1.sync.fenced.load(Ordering::Acquire)
    );
    assert!(
        matches!(shard1.healthy(), Err(Error::OutcomeUnknown(_)))
            && matches!(shard1.free_slots(), Err(Error::OutcomeUnknown(_)))
    );
    assert!(
        matches!(shard1.operation_id_at(0, 0), Err(Error::OutcomeUnknown(_)))
            && matches!(
                shard1.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
    );

    let dir2 = tempfile::tempdir()?;
    let shard2 = Arc::new(Shard::create_segmented(
        &dir2.path().join("poison-writer"),
        create_pool(dir2.path()),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard2);
            move || {
                let _g = s.sync.writer.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard2.sync.writer.is_poisoned()
            && matches!(
                shard2.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
            && shard2.sync.fenced.load(Ordering::Acquire)
    );
    assert!(matches!(shard2.healthy(), Err(Error::OutcomeUnknown(_))));
    Ok(())
}
