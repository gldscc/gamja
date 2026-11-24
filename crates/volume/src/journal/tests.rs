use super::*;
use crate::{Limits, device::Group};
use std::fs::OpenOptions;
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[test]
fn segmented_slot_validation_precedes_files_and_cursor() -> Result<()> {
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
    Ok(())
}

#[test]
fn segmented_pair_binding_recovers_only_the_complete_root() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};
    use std::os::unix::ffi::OsStrExt;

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

    // Observe a definite pre-witness I/O error, then ambiguity on both sides of certification.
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
            assert!(
                unknown.join("0/publication").is_file() && unknown.join("1/publication").is_file()
            );
        }
    }
    Ok(())
}

#[test]
fn checked_open_follows_the_held_directory_not_a_replacement_path() -> Result<()> {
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
    Ok(())
}

#[test]
fn local_journal_capacity_wait_is_bounded_and_does_not_reserve_a_slot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("store"), 64 << 20)?,
        Limits::default(),
    )?;
    let first = store.admit_journal()?;
    let second = store.admit_journal()?;
    assert_eq!(
        store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
        Some(false)
    );
    assert_eq!(store.activity().journal_waiters, 0);
    thread::scope(|scope| -> Result<()> {
        let waiter = scope.spawn(|| store.wait_for_local_journal_capacity(Duration::from_secs(2)));
        let start = Instant::now();
        while store.activity().journal_waiters == 0 {
            assert!(start.elapsed() < Duration::from_secs(1));
            thread::yield_now();
        }
        drop(first);
        assert_eq!(waiter.join().unwrap()?, Some(true));
        Ok(())
    })?;
    assert_eq!(store.activity().journal_waiters, 0);
    assert_eq!(store.activity().journal_appends, 1);
    let returned = store.admit_journal()?;
    drop((returned, second));

    let node = store.create_node_journal_admission(4, Duration::ZERO)?;
    store.attach_node_journal_admission(node)?;
    assert_eq!(
        store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
        None
    );
    Ok(())
}

#[test]
fn partitioned_journal_admission_leaves_one_append_slot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    assert!(store.limit_journal_slots(3).is_err());
    store.limit_journal_slots(1)?;
    let first = store.admit(Kind::Journal)?;
    assert!(matches!(
        store.admit(Kind::Journal),
        Err(Error::ResourceExhausted(_))
    ));
    drop(first);
    drop(store.admit(Kind::Journal)?);
    store.drain(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn shared_journal_slot_budget_is_borrowable_when_the_other_pool_is_idle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = tempfile::tempdir()?;
    let block = create_pool(dir.path());
    let files = create_pool(file.path());
    block.limit_journal_slots(1)?;
    let node = files.create_node_journal_admission(0, Duration::ZERO)?;
    block.attach_node_journal_admission(node.clone())?;
    files.attach_node_journal_admission(node.clone())?;
    assert!(files.attach_node_journal_admission(node).is_err());
    let a = files.admit(Kind::Journal)?;
    let b = files.admit(Kind::Journal)?;
    assert!(block.admit(Kind::Journal).is_err());
    assert_eq!(block.activity().journal_appends, 0);
    drop(b);
    let b = block.admit(Kind::Journal)?;
    assert!(files.admit(Kind::Journal).is_err());
    assert_eq!(files.activity().journal_appends, 1);
    assert_eq!(block.activity().journal_appends, 1);
    drop((a, b));
    assert_eq!(files.activity().journal_appends, 0);
    assert_eq!(block.activity().journal_appends, 0);
    Ok(())
}

#[test]
fn detached_journal_admission_survives_the_budget_owners_fence() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};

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
        assert_eq!(first.activity().journal_waiters, 0);
        assert_eq!(second.activity().journal_appends, 1);
        assert_eq!(second.budget_stats().used_bytes, before_wait + 1024);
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
        assert_eq!(second.activity().journal_appends, 2);
        assert_eq!(second.activity().journal_waiters, 0);
        assert_eq!(second.budget_stats().used_bytes, before_wait);
        drop((admitted, active));
        Ok(())
    })?;
    assert_eq!(second.activity().journal_appends, 0);
    let first_path = first_dir.path().join("pool");
    drop(first);
    let reopened = Group::open(&[first_path])?;
    assert!(!reopened.is_fenced());
    drop(second.admit(Kind::Journal)?);
    second.drain(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn bounded_journal_queue_yields_to_another_class_and_preserves_writer_capacity() -> Result<()> {
    use model::io::{Class, with_class};
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_waiters: 2,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("pool"), 64 << 20)?,
        limits,
    )?);
    let queue = store.create_node_journal_admission(2, Duration::from_secs(2))?;
    store.attach_node_journal_admission(queue)?;
    let first = with_class(Class::S3, || store.admit(Kind::Journal))?;
    let second = with_class(Class::S3, || store.admit(Kind::Journal))?;
    thread::scope(|scope| -> Result<()> {
        let (out, received) = mpsc::channel();
        let mut workers = Vec::new();
        // The last admitted class is S3. Block should get the next turn even though S3 queued first.
        for (waiting, class) in [(1, Class::S3), (2, Class::Block)] {
            let out = out.clone();
            let waiting_store = store.clone();
            let worker = scope.spawn(move || {
                let result = with_class(class, || waiting_store.admit(Kind::Journal));
                out.send((class, result)).unwrap();
            });
            workers.push(worker);
            let until = Instant::now() + Duration::from_secs(1);
            while store.activity().journal_waiters != waiting {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
        }
        let cow = store.begin_write()?;
        assert!(matches!(
            store.begin_write_wait(Duration::from_secs(1)),
            Err(Error::ResourceExhausted(ref reason)) if reason == "raw writer waiter limit reached"
        ));
        cow.abort()?;
        store.transaction(|tx| tx.put(b"independent writer", b"value"))?;
        drop(first);
        let (class, permit) = received.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(class, Class::Block);
        let permit = permit?;
        assert_eq!(store.activity().journal_appends, 2);
        drop(permit);
        let (class, permit) = received.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(class, Class::S3);
        drop(permit?);
        drop(second);
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(store.journal_queue_stats().peak_waiting, 2);
        assert_eq!(store.activity().journal_waiters, 0);
        Ok(())
    })
}

#[test]
fn canceled_journal_admission_releases_its_waiter_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let queue = store.create_node_journal_admission(2, Duration::from_millis(20))?;
    store.attach_node_journal_admission(queue)?;
    let first = store.admit(Kind::Journal)?;
    let second = store.admit(Kind::Journal)?;
    let bytes = store.budget_stats().used_bytes;
    assert!(matches!(
        store.admit(Kind::Journal),
        Err(Error::ResourceExhausted(ref reason)) if reason == "journal append wait timed out"
    ));
    assert_eq!(store.budget_stats().used_bytes, bytes);
    assert_eq!(store.activity().journal_waiters, 0);
    drop((first, second));
    store.drain(Duration::from_secs(1))?;
    assert!(store.admit(Kind::Journal).is_err());
    Ok(())
}

#[test]
fn drain_wakes_queued_journal_work_but_waits_for_active_appends() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let queue = store.create_node_journal_admission(2, Duration::from_secs(2))?;
    store.attach_node_journal_admission(queue)?;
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
            Err(Error::ResourceExhausted(ref reason)) if reason == "raw store is draining"
        ));
        assert!(!drain.is_finished());
        assert_eq!(store.activity().journal_appends, 2);
        drop((first, second));
        drain.join().unwrap()?;
        Ok(())
    })
}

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
fn independent_shards_publish_while_the_pool_writer_and_another_append_are_held() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let a = Shard::create_segmented(&dir.path().join("a"), store.clone(), 0).unwrap();
    let b = Arc::new(Shard::create_segmented(&dir.path().join("b"), store.clone(), 1).unwrap());
    let generation = store.generation().unwrap();
    let transaction = store.begin_write().unwrap();
    let held = a.append(b"still preparing").unwrap();
    let (out, done) = mpsc::channel();
    let active = b.clone();
    let worker = thread::spawn(move || {
        let bytes = vec![5; 1 << 20];
        out.send(active.append(&bytes).unwrap().publish(b"object b").unwrap())
            .unwrap();
    });
    let result = done.recv_timeout(Duration::from_secs(3));
    drop(held);
    transaction.abort().unwrap();
    worker.join().unwrap();

    let published = result.expect("shard publication waited for an independent writer");
    assert_eq!(published.sequence(), 1);
    assert_eq!(published.mutation(), b"object b");
    assert_eq!(published.payload_bytes(), 1 << 20);
    assert_eq!(store.generation().unwrap(), generation);
    let mut read = vec![0; 1 << 20];
    b.read_payload(published.extent(), &mut read).unwrap();
    assert!(read.iter().all(|&v| v == 5));
    assert!(store.budget_stats().peak_bytes <= store.limits().memory_bytes);
}

#[test]
fn payload_hashing_leaves_the_other_node_slot_available() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let first = Shard::create_segmented(&dir.path().join("first"), store.clone(), 0)?;
    let preparing = Shard::create_segmented(&dir.path().join("preparing"), store.clone(), 1)?;
    let independent = Shard::create_segmented(&dir.path().join("independent"), store.clone(), 2)?;
    store.attach_node_journal_admission(store.create_node_journal_admission(0, Duration::ZERO)?)?;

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
        assert_eq!(store.activity().journal_appends, 0);
        Ok(())
    })
}

#[test]
fn a_ready_append_rechecks_the_shard_fence_after_waiting_for_a_slot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    store.attach_node_journal_admission(
        store.create_node_journal_admission(8, Duration::from_secs(2))?,
    )?;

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
    })
}

#[test]
fn crash_after_payload_flush_discards_the_unpublished_tail() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0).unwrap();
    let first = shard
        .append(b"committed")
        .unwrap()
        .publish(b"first")
        .unwrap();
    let tail = first.cut.tail;
    drop(first);
    let unfinished = shard.append(b"durable orphan").unwrap();
    let segment_path = path.join("payload-0000000000000000");
    assert!(fs::metadata(&segment_path).unwrap().len() > tail);
    drop(unfinished);
    drop(shard);
    drop(store);
    let shard = Shard::open(&path, reopen_pool(dir.path()), 0).unwrap();
    assert_eq!(fs::metadata(&segment_path).unwrap().len(), tail);
    assert_eq!(
        shard
            .append(b"new")
            .unwrap()
            .publish(b"second")
            .unwrap()
            .sequence(),
        2
    );
}

#[test]
fn one_torn_publication_page_preserves_the_payload_and_missing_payload_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0).unwrap();
    let extent = shard
        .append(b"published")
        .unwrap()
        .publish(b"mutation")
        .unwrap()
        .extent();
    let first_copy = offsets(1)[0];
    shard.log.write_all_at(b"torn", first_copy).unwrap();
    shard.log.sync_data().unwrap();
    drop((shard, store));
    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 0).unwrap();
    let mut read = [0; 9];
    shard.read_payload(extent, &mut read).unwrap();
    assert_eq!(&read, b"published");
    drop((shard, store));
    let segment = OpenOptions::new()
        .write(true)
        .open(path.join("payload-0000000000000000"))
        .unwrap();
    segment.set_len(PAGE_BYTES as u64).unwrap();
    segment.sync_all().unwrap();
    drop(segment);
    assert!(matches!(
        Shard::open(&path, reopen_pool(dir.path()), 0),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn full_proof_reads_coalesce_adjacent_copies_with_the_existing_transfer_limit() -> Result<()> {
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
        assert_eq!(reads.operations, operations);
        assert_eq!(reads.completed_bytes, 2 * HEADER);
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
    different.mutation[0] ^= 1;
    shard.log.write_all_at(&different.encode(), second)?;
    assert!(matches!(
        shard.record(sequence, prior.sequence()),
        Err(Error::Corruption(message)) if message == "conflicting journal approval copies"
    ));
    shard.log.set_len(second + 1)?;
    assert!(matches!(
        shard.record(sequence, prior.sequence()),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
    ));
    Ok(())
}

#[test]
fn unified_ring_recovers_small_and_large_mutations_and_wraps_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("journal");
    let store = create_pool(root);
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    assert_eq!(&page_at(&shard.log, 0)?[..8], LOG_MAGIC);
    let small = vec![7; 64];
    let large = vec![8; MAX_MUTATION_BYTES];
    let first = shard.append(b"first")?.publish(&small)?;
    let second = shard.append(b"second")?.publish(&large)?;
    shard.log.write_all_at(&[0xFD; PAGE_BYTES], offsets(1)[0])?;
    shard.log.write_all_at(&[0xFD; PAGE_BYTES], offsets(2)[1])?;
    shard.log.sync_all()?;
    drop(shard.append(b"unapproved")?);
    drop((first, second, shard, store));

    let store = reopen_pool(root);
    let shard = Shard::open(&path, store.clone(), 0)?;
    assert_eq!(shard.state()?.committed.sequence, 2);
    assert_eq!(shard.record(1, 0)?.unwrap().mutation(), small);
    assert_eq!(shard.record(2, 0)?.unwrap().mutation(), large);
    for _ in 2..SLOTS {
        shard.append(b"fill")?.publish(&small)?;
    }
    let committed = shard.state()?.committed;
    let start = shard.state()?.checkpointed;
    store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
    shard.state()?.checkpointed = committed;
    let third = shard.append(b"wrap large")?.publish(&large)?;
    let fourth = shard.append(b"wrap small")?.publish(&small)?;
    assert_eq!(third.sequence(), SLOTS + 1);
    assert_eq!(fourth.sequence(), SLOTS + 2);
    drop((third, fourth, shard, store));

    let shard = Shard::open(&path, reopen_pool(root), 0)?;
    let state = shard.state()?;
    assert_eq!(
        (state.committed.sequence, state.checkpointed.sequence),
        (SLOTS + 2, SLOTS)
    );
    drop(state);
    assert_eq!(shard.record(SLOTS + 1, SLOTS)?.unwrap().mutation(), large);
    assert_eq!(shard.record(SLOTS + 2, SLOTS)?.unwrap().mutation(), small);
    Ok(())
}

#[test]
fn recovery_refuses_a_gap_in_live_certificates_and_shard_rebinding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0).unwrap();
    assert!(matches!(
        Shard::create_segmented(&dir.path().join("another"), store.clone(), 0),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        Shard::open(&path, store.clone(), 0),
        Err(Error::Conflict(_))
    ));
    shard.append(b"a").unwrap().publish(b"entry").unwrap();
    shard.append(b"b").unwrap().publish(b"entry").unwrap();
    for offset in offsets(1) {
        shard.log.write_all_at(&[0; PAGE_BYTES], offset).unwrap();
    }
    shard.log.sync_data().unwrap();
    drop(shard);
    assert!(matches!(
        Shard::open(&path, store, 0),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn drain_waits_for_admitted_publications_and_closes_new_append_admission() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let a = Shard::create_segmented(&dir.path().join("a"), store.clone(), 0).unwrap();
    let b = Shard::create_segmented(&dir.path().join("b"), store.clone(), 1).unwrap();
    let first = a.append(b"a").unwrap();
    let second = b.append(b"b").unwrap();
    assert_eq!(store.activity().journal_appends, 2);
    assert!(matches!(
        a.append(b"no additional worker"),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.drain(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(store.activity().draining);
    first.publish(b"first").unwrap();
    second.publish(b"second").unwrap();
    assert_eq!(store.activity().journal_appends, 0);
    store.drain(Duration::from_secs(1)).unwrap();
    assert!(matches!(
        b.append(b"closed"),
        Err(Error::ResourceExhausted(_))
    ));
    drop(a);
    drop(b);
    drop(store);

    let store = reopen_pool(dir.path());
    for (path, id, key) in [("a", 0, b"first".as_slice()), ("b", 1, b"second")] {
        let shard = Shard::open(&dir.path().join(path), store.clone(), id).unwrap();
        assert_eq!(shard.state().unwrap().committed.sequence, 1);
        assert_eq!(shard.record(1, 0).unwrap().unwrap().mutation(), key);
    }
}

#[test]
fn segmented_payload_replays_across_rotation_and_discards_only_the_unpublished_tail() -> Result<()>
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
    drop(shard);
    drop(store);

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
    drop(shard);
    drop(store);

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 2)?;
    assert_eq!(
        fs::metadata(path.join("payload-0000000000000001"))?.len(),
        committed_length
    );
    let entry = shard.append(&data[..325])?.publish(b"resumed")?;
    let address = shard.segment_address(entry.extent(), 0, 325)?;
    assert_eq!(address.segment, 1);
    assert_eq!(u64::from(address.offset), committed_length);
    Ok(())
}

#[test]
fn empty_append_preserves_segment_cut_without_creating_payload() -> Result<()> {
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
    assert_eq!(empty.sequence(), 2);
    assert_eq!(empty.payload_bytes(), 0);
    let next = path.join("payload-0000000000000001");
    assert!(!next.exists());
    let tear_at = offsets(2)[0];
    shard.log.write_all_at(b"torn", tear_at)?;
    shard.log.sync_data()?;
    drop((empty, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store, 0)?;
    let tail = crate::SEGMENT_BYTES + HEADER;
    assert_eq!(shard.state()?.committed.tail, tail);
    assert!(!next.exists());
    let recovered = shard.record(2, 1)?.unwrap();
    assert_eq!(recovered.mutation(), b"admin");
    assert_eq!(recovered.payload_bytes(), 0);
    assert_eq!(recovered.extent().hash(), *blake3::hash(b"").as_bytes());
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

    // Advance to slot SLOTS - 2 so a 4-item batch wraps across slot 63 -> slot 0.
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
    assert_eq!(
        proof_barriers, 1,
        "4-item wrapping batch must execute exactly one proof durability barrier"
    );
    drop((published, shard, store));

    let store = reopen_pool(dir.path());
    let reopened = Shard::open(&path, store, 0)?;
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
    // Missing any slot (first, middle, or last) of an unacknowledged tail batch [2, 3, 4]
    // truncates cleanly back to sequence 1, zeroes orphans, and allows a fresh smaller batch.
    for missing_seq in [2u64, 3, 4] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("torn-tail");
        let store = create_pool(dir.path());
        let shard = Shard::create_segmented(&path, store.clone(), 0)?;
        let committed = shard.append(b"committed-1")?.publish(b"c1")?;
        assert_eq!(committed.sequence(), 1);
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
        // Publish a fresh single-item batch at seq 2 and reopen again: must NOT see ghost slot 4!
        let fresh = shard.append(b"fresh-2")?.publish(b"f2")?;
        assert_eq!(fresh.sequence(), 2);
        drop((fresh, shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&path, store, 0)?;
        assert_eq!(shard.state()?.committed.sequence, 2);
        assert_eq!(shard.record(2, 0)?.unwrap().mutation(), b"f2");
    }

    // Wiping slot 2 of committed batch [1, 2] when a later batch [3] exists MUST fail closed.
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
