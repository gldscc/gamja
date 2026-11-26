use super::*;
use crate::{
    Limits,
    device::{FaultAction, FaultInjection, Group},
};
use std::{
    fs::OpenOptions,
    os::unix::ffi::OsStrExt,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn create_pool(root: &Path) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(root.join("pool"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

pub(super) fn reopen_pool(root: &Path) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::open(&[root.join("pool")]).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

#[test]
fn segmented_binding_slot_validation_and_held_directory_open() -> Result<()> {
    // 1. Out-of-range shard slot fails before creating files or advancing store generation.
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let path = dir.path().join("unsupported");
        let shard = DEVICES as u16;
        let before = store.generation()?;
        assert!(matches!(
            Shard::create_segmented(&path, store.clone(), shard),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!path.exists());
        assert!(!Shard::has_binding(&store, shard)?);
        assert_eq!(store.generation()?, before);
    }

    // 2. Checked open follows the held directory fd even after path replacement and rejects symlinks.
    {
        let root = tempfile::tempdir()?;
        let original = root.path().join("journal");
        let renamed = root.path().join("retained");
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
        assert!(open_file(&original.join("alias"), false, &directory).is_err());
        assert!(open_file(&original.join("new"), true, &directory).is_ok());
        assert!(renamed.join("new").is_file());
        assert!(!original.join("new").exists());
        #[cfg(target_os = "linux")]
        assert_eq!(
            directory.directory_path(&original).canonicalize()?,
            renamed.canonicalize()?
        );
    }

    // 3. Segmented pair binding recovers only the complete root across pre-witness and ambiguous faults.
    const SHARDS: [u16; 2] = [2, 3];
    const ROOT_PATH: &[u8] = b"test/journal-pair/path";
    let bind =
        |tx: &mut Transaction<'_>, path: &Path| tx.put(ROOT_PATH, path.as_os_str().as_bytes());
    let measured = tempfile::tempdir()?;
    let store = create_pool(measured.path());
    let anchor = measured.path().join("sidecar");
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
    assert_eq!(store.generation()?, before);
    assert!(!Shard::has_binding(&store, SHARDS[0])? && !Shard::has_binding(&store, SHARDS[1])?);
    assert!(store.get(ROOT_PATH)?.is_none());
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(None)?;
        tx.abort()?;
    }
    let both = Shard::create_segmented_pair_with_binding(&anchor, store.clone(), SHARDS, bind)?;
    assert_eq!(store.generation()?, before + 1);
    assert!(both.iter().all(|shard| !shard.has_pending().unwrap()));
    assert_eq!(fs::read(&sentinel)?, b"unpublished sibling");
    let events = store.inner.group.lock().unwrap().io_events();
    assert!(events > 4);

    for (event, action, ambiguous, durable) in [
        (events - 3, FaultAction::FailAfter, false, false),
        (events - 2, FaultAction::FailBefore, true, false),
        (events, FaultAction::FailAfter, true, true),
    ] {
        let root = tempfile::tempdir()?;
        let store = create_pool(root.path());
        let anchor = root.path().join("sidecar");
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection { event, action }))?;
        tx.abort()?;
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
        if ambiguous {
            assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
        } else {
            assert!(matches!(result, Err(Error::Io(_))));
        }
        let unknown = unknown.unwrap();
        assert!(SHARDS.iter().all(|&id| {
            store.inner.journal_segments[usize::from(id)]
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
            assert!(both.iter().all(|shard| !shard.has_pending().unwrap()));
            assert_ne!(
                store.get(ROOT_PATH)?.as_deref(),
                Some(unknown.as_os_str().as_bytes())
            );
        }
    }
    Ok(())
}

#[test]
fn journal_admission_borrowing_fairness_drain_and_fence_survival() -> Result<()> {
    use model::io::{Class, with_class};

    // 1. Local capacity wait, slot partitioning, and shared cross-pool borrowing.
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let first = store.admit_journal()?;
        let second = store.admit_journal()?;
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
        assert!(store.attach_node_journal_admission(node).is_err());
        assert_eq!(
            store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
            None
        );
        let a = store.admit(Kind::Journal)?;
        let b = store.admit(Kind::Journal)?;
        assert!(block.admit(Kind::Journal).is_err());
        drop(b);
        let b = block.admit(Kind::Journal)?;
        assert!(store.admit(Kind::Journal).is_err());
        drop((a, b));
    }

    // 2. Detached node journal admission survives budget owner's fence.
    {
        let first_dir = tempfile::tempdir()?;
        let second_dir = tempfile::tempdir()?;
        let first = create_pool(first_dir.path());
        let second = create_pool(second_dir.path());
        let node = first.create_node_journal_admission(4, Duration::from_secs(2))?;
        first.attach_node_journal_admission(node.clone())?;
        second.attach_node_journal_admission(node)?;
        let retiring = first.admit(Kind::Journal)?;
        let active = second.admit(Kind::Journal)?;
        let before_wait = second.budget_stats().used_bytes;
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
            assert!(tx.commit().is_err());
            assert!(first.is_fenced());
            assert!(matches!(
                first.admit(Kind::Journal),
                Err(Error::OutcomeUnknown(_))
            ));
            drop(retiring);
            let admitted = next.join().unwrap()?;
            assert_eq!(second.budget_stats().used_bytes, before_wait);
            drop((admitted, active));
            Ok(())
        })?;
        second.drain(Duration::from_secs(1))?;
    }

    // 3. Class fairness, writer-waiter isolation, timeout budget cleanup, fence recheck, and drain.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shard");
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits {
                max_write_waiters: 2,
                ..Limits::default()
            },
        )?);
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        let queue = store.create_node_journal_admission(2, Duration::from_secs(2))?;
        store.attach_node_journal_admission(queue)?;

        let first = with_class(Class::S3, || store.admit(Kind::Journal))?;
        let second = with_class(Class::S3, || store.admit(Kind::Journal))?;
        thread::scope(|scope| -> Result<()> {
            let (out, received) = mpsc::channel();
            let mut workers = Vec::new();
            for (waiting, class) in [(1, Class::S3), (2, Class::Block)] {
                let out = out.clone();
                let waiting_store = store.clone();
                workers.push(scope.spawn(move || {
                    let result = with_class(class, || waiting_store.admit(Kind::Journal));
                    out.send((class, result)).unwrap();
                }));
                let until = Instant::now() + Duration::from_secs(1);
                while store.activity().journal_waiters != waiting {
                    assert!(Instant::now() < until);
                    thread::yield_now();
                }
            }
            let cow = store.begin_write()?;
            assert!(matches!(
                store.begin_write_wait(Duration::from_secs(1)),
                Err(Error::ResourceExhausted(ref r)) if r == "raw writer waiter limit reached"
            ));
            cow.abort()?;
            store.transaction(|tx| tx.put(b"independent writer", b"value"))?;
            drop(first);
            let (class, permit) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(class, Class::Block);
            drop(permit?);
            let (class, permit) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(class, Class::S3);
            drop(permit?);
            drop(second);
            for w in workers {
                w.join().unwrap();
            }
            assert_eq!(store.journal_queue_stats().peak_waiting, 2);
            Ok(())
        })?;

        // Ready append rechecks shard fence after waiting for a slot.
        thread::scope(|scope| -> Result<()> {
            let first = store.admit(Kind::Journal)?;
            let second = store.admit(Kind::Journal)?;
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

        // Drain wakes queued waiters immediately and waits for active appends to finish.
        let first = store.admit(Kind::Journal)?;
        let second = store.admit(Kind::Journal)?;
        thread::scope(|scope| -> Result<()> {
            let waiter = scope.spawn(|| store.admit(Kind::Journal));
            let until = Instant::now() + Duration::from_secs(1);
            while store.activity().journal_waiters == 0 {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
            let drain = scope.spawn(|| store.drain(Duration::from_secs(1)));
            assert!(matches!(
                waiter.join().unwrap(),
                Err(Error::ResourceExhausted(ref r)) if r == "raw store is draining"
            ));
            assert!(!drain.is_finished());
            drop((first, second));
            drain.join().unwrap()?;
            Ok(())
        })?;
        assert!(store.admit(Kind::Journal).is_err());
    }

    // 4. Timed-out admission releases waiter budget cleanly.
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    store.attach_node_journal_admission(
        store.create_node_journal_admission(2, Duration::from_millis(20))?,
    )?;
    let first = store.admit(Kind::Journal)?;
    let second = store.admit(Kind::Journal)?;
    let bytes = store.budget_stats().used_bytes;
    assert!(matches!(
        store.admit(Kind::Journal),
        Err(Error::ResourceExhausted(ref r)) if r == "journal append wait timed out"
    ));
    assert_eq!(store.budget_stats().used_bytes, bytes);
    drop((first, second));
    Ok(())
}

#[test]
fn independent_shards_payload_hashing_and_proof_coalescing_checks() -> Result<()> {
    // 1. Independent shards publish concurrently while pool writer and sibling append are held.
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
        let transaction = store.begin_write()?;
        let held = a.append(b"still preparing")?;
        let (out, done) = mpsc::channel();
        let active = b.clone();
        let worker = thread::spawn(move || {
            let bytes = vec![5; 1 << 20];
            out.send(active.append(&bytes).unwrap().publish(b"object b").unwrap())
                .unwrap();
        });
        let result = done.recv_timeout(Duration::from_secs(3));
        drop(held);
        transaction.abort()?;
        worker.join().unwrap();

        let published = result.expect("shard publication waited for independent writer");
        assert_eq!(
            (published.sequence(), published.payload_bytes()),
            (1, 1 << 20)
        );
        assert_eq!(store.generation()?, generation);
        let mut read = vec![0; 1 << 20];
        b.read_payload(published.extent(), &mut read)?;
        assert!(read.iter().all(|&v| v == 5));
        assert!(store.budget_stats().peak_bytes <= store.limits().memory_bytes);
    }

    // 2. Payload hashing releases node admission so an independent shard can publish.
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
        let (entered, hashing) = mpsc::channel();
        let (resume, released) = mpsc::channel();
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
                .and_then(|append| append.publish(b"independent"));
            resume.send(()).unwrap();
            drop(held);
            let prepared = worker.join().unwrap()?;
            assert_eq!(slots_during_hash, 1);
            assert_eq!((other?.sequence(), prepared.sequence()), (1, 1));
            Ok(())
        })?;
    }

    // 3. Proof reads coalesce adjacent copies under transfer limit and reject conflicting/truncated copies.
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let path = dir.path().join("journal");
    let mut shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let prior = shard.append(&[])?.publish(b"first")?;
    let newest = shard.append(&[])?.publish(b"second")?;
    let sequence = newest.sequence();
    for (transfer, operations) in [(2 * PAGE_BYTES, 1), (PAGE_BYTES, 2)] {
        shard.log.isolate_queue_for_test(transfer)?;
        let record = shard.record(sequence, 0)?.unwrap();
        assert_eq!(record.mutation(), b"second");
        let reads = shard.log.queue_stats().unwrap().by_op[crate::device::IoOp::Read as usize];
        assert_eq!(
            (reads.operations, reads.completed_bytes),
            (operations, 2 * HEADER)
        );
    }
    let [_, second] = offsets(sequence);
    let first_record = shard.record(prior.sequence(), 0)?.unwrap();
    let mut different = shard.record(sequence, 0)?.unwrap();
    shard.log.write_all_at(&first_record.encode(), second)?;
    assert_eq!(
        shard
            .record(sequence, prior.sequence())?
            .unwrap()
            .mutation(),
        b"second"
    );
    different.mutation.to_mut()[0] ^= 1;
    shard.log.write_all_at(&different.encode(), second)?;
    assert!(matches!(
        shard.record(sequence, prior.sequence()),
        Err(Error::Corruption(msg)) if msg == "conflicting journal approval copies"
    ));
    shard.log.set_len(second + 1)?;
    assert!(matches!(
        shard.record(sequence, prior.sequence()),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
    ));
    Ok(())
}

#[test]
fn ring_recovery_torn_pages_gaps_rotation_and_empty_append_cut() -> Result<()> {
    // 1. Torn proof copy preserves payload, unpublished tail truncates, missing payload & live gaps fail closed.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shard");
        let store = create_pool(dir.path());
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
        let extent = first.extent();
        let tail = first.cut.tail;
        drop(first);
        let unfinished = shard.append(b"durable orphan")?;
        let seg_path = path.join("payload-0000000000000000");
        assert!(fs::metadata(&seg_path)?.len() > tail);
        drop(unfinished);
        shard.log.write_all_at(b"torn", offsets(1)[0])?;
        shard.log.sync_data()?;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        assert_eq!(fs::metadata(&seg_path)?.len(), tail);
        let mut read = [0; 9];
        shard.read_payload(extent, &mut read)?;
        assert_eq!(&read, b"published");
        shard.append(b"second")?.publish(b"m2")?;
        for offset in offsets(1) {
            shard.log.write_all_at(&[0; PAGE_BYTES], offset)?;
        }
        shard.log.sync_data()?;
        drop(shard);
        assert!(matches!(
            Shard::open(&path, store, 0),
            Err(Error::Corruption(_))
        ));

        // Truncating payload segment below committed cut fails closed on open.
        let dir2 = tempfile::tempdir()?;
        let path2 = dir2.path().join("missing-pay");
        let store2 = create_pool(dir2.path());
        let shard2 = Shard::create_segmented(&path2, store2.clone(), 0)?;
        shard2.append(b"published")?.publish(b"m")?;
        drop((shard2, store2));
        let segment = OpenOptions::new()
            .write(true)
            .open(path2.join("payload-0000000000000000"))?;
        segment.set_len(PAGE_BYTES as u64)?;
        segment.sync_all()?;
        drop(segment);
        assert!(matches!(
            Shard::open(&path2, reopen_pool(dir2.path()), 0),
            Err(Error::Corruption(_))
        ));
    }

    // 2. Unified ring recovers small + MAX_MUTATION_BYTES records and wraps cleanly after checkpoint.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ring");
        let store = create_pool(dir.path());
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        assert_eq!(&page_at(&shard.log, 0)?[..8], LOG_MAGIC);
        let small = vec![7; 64];
        let large = vec![8; MAX_MUTATION_BYTES];
        shard.append(b"first")?.publish(&small)?;
        shard.append(b"second")?.publish(&large)?;
        shard.log.write_all_at(&[0xFD; PAGE_BYTES], offsets(1)[0])?;
        shard.log.write_all_at(&[0xFD; PAGE_BYTES], offsets(2)[1])?;
        shard.log.sync_all()?;
        drop(shard.append(b"unapproved")?);
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        assert_eq!(shard.state()?.committed.sequence, 2);
        assert_eq!(shard.record(2, 0)?.unwrap().mutation(), large);
        for _ in 2..SLOTS {
            shard.append(b"fill")?.publish(&small)?;
        }
        let committed = shard.state()?.committed;
        let start = shard.state()?.checkpointed;
        store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
        shard.state()?.checkpointed = committed;
        assert_eq!(
            shard.append(b"wrap")?.publish(&large)?.sequence(),
            SLOTS + 1
        );
        drop((shard, store));

        let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
        assert_eq!(shard.state()?.committed.sequence, SLOTS + 1);
        assert_eq!(shard.record(SLOTS + 1, SLOTS)?.unwrap().mutation(), large);
    }

    // 3. Segmented payload replays across segment rotation and empty append preserves segment cut.
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let path = dir.path().join("segmented");
        let shard = Shard::create_segmented(&path, store.clone(), 2)?;
        let data = vec![43; 1 << 20];
        let mut last = None;
        for _ in 0..crate::SEGMENT_BYTES / (1 << 20) {
            let entry = shard.append(&data)?.publish(b"object")?;
            last = Some(shard.segment_address(entry.extent(), 0, data.len())?);
        }
        let last = last.unwrap();
        assert_eq!(last.segment, 1);
        assert!(matches!(
            shard.append(&data[256..]),
            Err(Error::ResourceExhausted(_))
        ));
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 2)?;
        let mut out = vec![0; data.len()];
        store.snapshot()?.read_bytes(last, &mut out)?;
        assert_eq!(out, data);
        let (start, committed) = {
            let state = shard.state()?;
            (state.checkpointed, state.committed)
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
        let address = shard.segment_address(entry.extent(), 0, 325)?;
        assert_eq!(
            (address.segment, u64::from(address.offset)),
            (1, committed_length)
        );
    }

    // Empty append at exact segment boundary advances cut without creating the next payload file.
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("empty");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let first_record = shard.append(b"body")?.publish(b"old")?;
    let first = shard.segments.append_file(HEADER)?;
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

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 0)?;
    let empty = shard.append(&[])?.publish(b"admin")?;
    assert_eq!((empty.sequence(), empty.payload_bytes()), (2, 0));
    let next = path.join("payload-0000000000000001");
    assert!(!next.exists());
    shard.log.write_all_at(b"torn", offsets(2)[0])?;
    shard.log.sync_data()?;
    drop((empty, shard, store));

    let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    let tail = crate::SEGMENT_BYTES + HEADER;
    assert_eq!(shard.state()?.committed.tail, tail);
    assert!(!next.exists());
    let data = shard.append(b"data")?.publish(b"next")?;
    assert_eq!(data.extent().offset, tail);
    assert_eq!(fs::metadata(next)?.len(), 2 * HEADER);
    Ok(())
}

#[test]
fn batch_publish_uses_single_proof_barrier_and_wraps_ring_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("batch");
    let store = create_pool(dir.path());
    let mut shard = Shard::create_segmented(&path, store.clone(), 0)?;

    for _ in 0..SLOTS - 2 {
        shard.append(&[])?.publish(b"seed")?;
    }
    let committed = shard.state()?.committed;
    let start = shard.state()?.checkpointed;
    store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
    shard.state()?.checkpointed = committed;

    shard.log.isolate_queue_for_test(16 * PAGE_BYTES)?;
    let mut m0 = *b"m0";
    let mut m1 = *b"m1";
    let mut m2 = *b"m2";
    let mut m3 = *b"m3";
    let b0 = [1u8; 13];
    let b2 = [2u8; PAGE_BYTES + 7];
    let b3 = [3u8; 5];
    let f0 = [b0.as_slice()];
    let f2 = [b2.as_slice()];
    let f3 = [b3.as_slice()];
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
        assert_eq!(record.sequence(), SLOTS - 1 + idx as u64);
        assert_eq!(record.batch_start(), SLOTS - 1);
        assert_eq!(record.batch_len(), 4);
        assert_eq!(record.extent().offset % HEADER, 0);
    }
    let stats = shard.log.queue_stats().unwrap();
    let proof_barriers = stats.by_op[crate::device::IoOp::Flush as usize].operations
        + stats.by_op[crate::device::IoOp::DurableWrite as usize].operations;
    assert_eq!(proof_barriers, 1);
    drop((published, shard, store));

    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    assert_eq!(reopened.state()?.committed.sequence, SLOTS + 2);
    let mut read0 = [0u8; 13];
    let mut read2 = [0u8; PAGE_BYTES + 7];
    let mut read3 = [0u8; 5];
    reopened.read_payload(
        reopened.record(SLOTS - 1, SLOTS - 2)?.unwrap().extent(),
        &mut read0,
    )?;
    assert_eq!(read0, b0);
    assert_eq!(
        reopened.record(SLOTS, SLOTS - 2)?.unwrap().payload_bytes(),
        0
    );
    reopened.read_payload(
        reopened.record(SLOTS + 1, SLOTS - 2)?.unwrap().extent(),
        &mut read2,
    )?;
    assert_eq!(read2, b2);
    reopened.read_payload(
        reopened.record(SLOTS + 2, SLOTS - 2)?.unwrap().extent(),
        &mut read3,
    )?;
    assert_eq!(read3, b3);
    Ok(())
}

#[test]
fn torn_tail_batch_truncates_cleanly_while_mid_gap_fails_closed() -> Result<()> {
    for missing_seq in [2u64, 3, 4] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("torn-tail");
        let store = create_pool(dir.path());
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        let committed = shard.append(b"committed-1")?.publish(b"c1")?;
        let committed_tail = committed.cut.tail;

        let mut m2 = *b"m2";
        let mut m3 = *b"m3";
        let mut m4 = *b"m4";
        let f2 = [b"pay2".as_slice()];
        let f3 = [b"pay3".as_slice()];
        let f4 = [b"pay4".as_slice()];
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
            shard.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.log.sync_data()?;
        drop((committed, shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store.clone(), 0)?;
        assert_eq!(shard.state()?.committed.sequence, 1);
        assert_eq!(shard.state()?.committed.tail, committed_tail);
        let fresh = shard.append(b"fresh-2")?.publish(b"f2")?;
        assert_eq!(fresh.sequence(), 2);
        drop((fresh, shard, store));

        let shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
        assert_eq!(shard.state()?.committed.sequence, 2);
        assert_eq!(shard.record(2, 0)?.unwrap().mutation(), b"f2");
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mid-gap");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let mut m1 = *b"m1";
    let mut m2 = *b"m2";
    let f1 = [b"p1".as_slice()];
    let f2 = [b"p2".as_slice()];
    let mut first_batch = [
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
    ];
    shard.publish_batch(&mut first_batch, |_| Ok(()))?;
    shard.append(b"p3")?.publish(b"m3")?;
    for off in offsets(2) {
        shard.log.write_all_at(&[0; PAGE_BYTES], off)?;
    }
    shard.log.sync_data()?;
    drop((shard, store));

    assert!(matches!(
        Shard::open(&path, reopen_pool(dir.path()), 0),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn zero_copy_batch_commit_borrowed_write_and_owned_replay() -> Result<()> {
    use std::borrow::Cow;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("zero-copy-batch");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;

    // 1. Verify RecordData borrows item.encoded without heap copy on write and decodes as Cow::Owned.
    let mut m_a = *b"alpha-mutation-payload";
    let mut m_b = *b"beta-mutation-payload";
    let ptr_a = m_a.as_ptr();
    let ptr_b = m_b.as_ptr();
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
        incarnation: shard.identity.incarnation,
        offset: HEADER,
        bytes: 0,
        payload_hash: *blake3::hash(b"").as_bytes(),
        mutation: Cow::Borrowed(&m_b),
        batch_start: 1,
        batch_len: 2,
        cut: format::Cursor {
            sequence: 2,
            tail: HEADER,
        },
    };
    assert!(matches!(borrowed_a.mutation, Cow::Borrowed(_)));
    assert_eq!(borrowed_a.mutation().as_ptr(), ptr_a);
    assert_eq!(borrowed_b.mutation().as_ptr(), ptr_b);

    let encoded_a = borrowed_a.encode();
    let decoded_a = Record::decode(&encoded_a, shard.identity)?.expect("valid record");
    assert!(matches!(decoded_a.mutation, Cow::Owned(_)));
    assert_eq!(decoded_a.mutation(), &m_a);
    assert_eq!(decoded_a.sequence(), 1);
    assert_eq!(decoded_a.batch_start(), 1);
    assert_eq!(decoded_a.batch_len(), 2);

    // 2. Roundtrip batch commit (fused path when supported, unfused fallback otherwise) + WAL replay.
    let p_a = [b"pay-alpha".as_slice()];
    let p_b = [b"pay-beta".as_slice()];
    let mut items = [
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
    ];
    let published = shard.publish_batch(&mut items, |_| Ok(()))?;
    assert_eq!(published.len(), 2);
    assert_eq!(published[0].mutation(), b"alpha-mutation-payload");
    assert_eq!(published[1].mutation(), b"beta-mutation-payload");
    drop((published, shard, store));

    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    assert_eq!(reopened.state()?.committed.sequence, 2);
    let r1 = reopened.record(1, 0)?.unwrap();
    let r2 = reopened.record(2, 0)?.unwrap();
    assert!(matches!(r1.mutation, Cow::Owned(_)));
    assert!(matches!(r2.mutation, Cow::Owned(_)));
    assert_eq!(r1.mutation(), b"alpha-mutation-payload");
    assert_eq!(r2.mutation(), b"beta-mutation-payload");
    let mut out_a = [0u8; 9];
    let mut out_b = [0u8; 8];
    reopened.read_payload(r1.extent(), &mut out_a)?;
    reopened.read_payload(r2.extent(), &mut out_b)?;
    assert_eq!(&out_a, b"pay-alpha");
    assert_eq!(&out_b, b"pay-beta");
    Ok(())
}

#[test]
fn shard_state_and_writer_poison_fail_closed_with_fencing() -> Result<()> {
    // 1. Poisoning Shard::state fences the shard and rejects all subsequent state/append calls.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("poison-state");
        let store = create_pool(dir.path());
        let shard = Arc::new(Shard::create_segmented(&path, store, 0)?);

        let shard_bg = Arc::clone(&shard);
        let panicked = thread::spawn(move || {
            let _guard = shard_bg.state.lock().unwrap();
            panic!("simulated panic while holding shard state lock");
        })
        .join();
        assert!(panicked.is_err());
        assert!(shard.state.is_poisoned());

        assert!(matches!(shard.has_pending(), Err(Error::OutcomeUnknown(_))));
        assert!(shard.fenced.load(Ordering::Acquire));
        assert!(matches!(shard.healthy(), Err(Error::OutcomeUnknown(_))));
        assert!(matches!(shard.free_slots(), Err(Error::OutcomeUnknown(_))));
        assert!(matches!(
            shard.operation_id_at(0, 0),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            shard.append(b"after-state-poison").map(|_| ()),
            Err(Error::OutcomeUnknown(_))
        ));
    }

    // 2. Poisoning Shard::writer fences the shard and rejects append/publish paths.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("poison-writer");
        let store = create_pool(dir.path());
        let shard = Arc::new(Shard::create_segmented(&path, store, 0)?);

        let shard_bg = Arc::clone(&shard);
        let panicked = thread::spawn(move || {
            let _guard = shard_bg.writer.lock().unwrap();
            panic!("simulated panic while holding shard writer lock");
        })
        .join();
        assert!(panicked.is_err());
        assert!(shard.writer.is_poisoned());

        assert!(matches!(
            shard.append(b"after-writer-poison").map(|_| ()),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(shard.fenced.load(Ordering::Acquire));
        assert!(matches!(shard.healthy(), Err(Error::OutcomeUnknown(_))));
    }

    Ok(())
}
