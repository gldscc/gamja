use super::*;
use crate::{Limits, device::Group};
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
                .append_parts_checked(parts, body.len() as u64, AppendMode::Buffered)?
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
    let first_copy = if shard.compact_proof.is_some() {
        compact_offset(1) + proof::COMPACT_START
    } else {
        offsets(1)[0]
    };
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
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    // Exercise the full-page proof path (used on non-4 KiB filesystems).
    shard.log.set_len(LOG_LENGTH)?;
    shard
        .log
        .write_all_at(&shard.identity.encode(SEGMENTED_LOG_MAGIC), 0)?;
    shard.log.sync_all()?;
    drop((shard, store));
    let mut shard = Shard::open(&path, reopen_pool(dir.path()), 0)?;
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
fn mixed_publication_recovers_either_size_and_ignores_the_reused_slot_occupant() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("journal");
    let store = create_pool(root);
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    assert_eq!(&page_at(&shard.log, 0)?[..8], MIXED_LOG_MAGIC);
    let limit = Record::mutation_limit(proof::COMPACT_BYTES);
    let small = vec![7; limit];
    let large = vec![8; limit + 1];
    let first = shard.append(b"first")?.publish(&small)?;
    let second = shard.append(b"second")?.publish(&large)?;
    assert!(
        ProofIo::Full
            .read(&shard.log, offsets(1)[0], shard.identity, 0)?
            .is_none()
    );
    assert!(
        shard
            .compact_proof
            .as_ref()
            .unwrap()
            .read(&shard.log, compact_offset(2), shard.identity, 0)?
            .is_none()
    );
    shard
        .log
        .write_all_at(&[0xFD; PAGE_BYTES], compact_offset(1))?;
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
    let third = shard.append(b"full over compact")?.publish(&large)?;
    let fourth = shard.append(b"compact over full")?.publish(&small)?;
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
    if shard.compact_proof.is_some() {
        shard
            .log
            .write_all_at(
                &[0; 2 * proof::COMPACT_BYTES],
                compact_offset(1) + proof::COMPACT_START,
            )
            .unwrap();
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
    let committed_length = fs::metadata(path.join("payload-0000000000000001"))?.len() - 325;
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
    let tear_at = if shard.compact_proof.is_some() {
        compact_offset(2) + proof::COMPACT_START
    } else {
        offsets(2)[0]
    };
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
    assert_eq!(fs::metadata(next)?.len(), HEADER + 4);
    Ok(())
}

#[test]
fn stable_sector_without_approval_is_invisible_and_its_offset_can_be_reused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sector");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let old = shard
        .append_single_transfer(&[3; PAGE_BYTES])?
        .publish(b"old")?
        .extent();
    let staged = shard.append_single_transfer(&[5; PAGE_BYTES])?;
    assert!(staged.payload_stable);
    let offset = staged.offset;
    drop(staged);
    drop((shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store, 0)?;
    assert_eq!(shard.state()?.committed.sequence, 1);
    let new = shard.append(&[7; PAGE_BYTES])?.publish(b"new")?.extent();
    assert_eq!(new.offset, offset);
    let mut page = [0; PAGE_BYTES];
    shard.read_payload(old, &mut page)?;
    assert_eq!(page, [3; PAGE_BYTES]);
    shard.read_payload(new, &mut page)?;
    assert_eq!(page, [7; PAGE_BYTES]);
    Ok(())
}

#[test]
fn single_transfer_path_buffers_a_payload_larger_than_the_device_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    // Populate segment 0 and isolate its queue to a 4 KiB max transfer.
    let _ = shard.append(b"seed")?.publish(b"seed")?;
    shard.segments.isolate_cached_queue_for_test(PAGE_BYTES)?;
    let payload = [7; 2 * PAGE_BYTES];
    let staged = shard.append_single_transfer(&payload)?;
    assert!(!staged.payload_stable);
    let extent = staged
        .publish(b"visible only after the payload barrier")?
        .extent();
    drop((shard, store));
    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0)?;
    let mut recovered = [0; 2 * PAGE_BYTES];
    reopened.read_payload(extent, &mut recovered)?;
    assert_eq!(recovered, payload);
    Ok(())
}
