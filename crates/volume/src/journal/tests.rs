use super::*;
use crate::{Limits, device::Group};
use std::{sync::mpsc, thread};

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
    let verify: FrameVerifier = |_, _, _| Ok(());
    let bind =
        |tx: &mut Transaction<'_>, path: &Path| tx.put(ROOT_PATH, path.as_os_str().as_bytes());
    let measured = tempfile::tempdir()?;
    let store = create_pool(measured.path());
    let anchor = measured.path().join("sidecar");
    let before = store.generation()?;
    let mut abandoned = None;
    assert!(matches!(
        Shard::create_segmented_pair_with_binding(
            &anchor,
            store.clone(),
            SHARDS,
            verify,
            |tx, path| {
                abandoned = Some(path.to_owned());
                assert!(
                    path.join("0/publication").is_file() && path.join("1/publication").is_file()
                );
                bind(tx, path)?;
                Err(Error::Conflict("injected before binding".into()))
            }
        ),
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
    let both =
        Shard::create_segmented_pair_with_binding(&anchor, store.clone(), SHARDS, verify, bind)?;
    assert_eq!(store.generation()?, before + 1);
    assert!(both.iter().all(Shard::is_unused));
    assert_eq!(fs::read(&sentinel)?, b"unpublished sibling");
    let events = store.inner.group.lock().unwrap().io_events();
    assert!(events > 4);

    // Observe a definite pre-witness I/O error, then ambiguity on both sides of certification.
    for (event, action, ambiguous, durable) in [
        (events - 4, FaultAction::FailAfter, false, false),
        (events - 3, FaultAction::FailBefore, true, false),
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
            verify,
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
                    Shard::open_with_frame_verifier(
                        &unknown.join(lane.to_string()),
                        store.clone(),
                        id,
                        verify
                    )?
                    .is_unused()
                );
            }
        } else {
            assert!(store.get(ROOT_PATH)?.is_none());
            let both = Shard::create_segmented_pair_with_binding(
                &anchor,
                store.clone(),
                SHARDS,
                verify,
                bind,
            )?;
            assert!(both.iter().all(Shard::is_unused));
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
fn files_slot_binding_and_cursor_commit_together_and_reopen() -> Result<()> {
    const SHARD: u16 = 5;
    const BINDING: &[u8] = b"test/files-binding";
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let before = store.generation()?;
    let unbound = store.snapshot()?;
    let verify: FrameVerifier = |_, _, _| Ok(());
    assert!(matches!(
        Shard::create_segmented_with_binding(
            &dir.path().join("discarded"),
            store.clone(),
            SHARD,
            Some(verify),
            |tx| {
                tx.put(BINDING, b"files")?;
                Err(Error::Conflict("injected binding failure".into()))
            },
        ),
        Err(Error::Conflict(_))
    ));
    assert!(!Shard::has_binding(&store, SHARD)?);
    assert!(store.get(BINDING)?.is_none());
    assert_eq!(store.generation()?, before);

    let path = dir.path().join("files");
    let shard =
        Shard::create_segmented_with_binding(&path, store.clone(), SHARD, Some(verify), |tx| {
            tx.put(BINDING, b"files")
        })?;
    assert_eq!(store.generation()?, before + 1);
    assert!(matches!(
        shard.checkpoint_sequence(&unbound),
        Err(Error::Corruption(_))
    ));
    drop(unbound);
    assert!(Shard::has_binding(&store, SHARD)?);
    assert!(shard.is_unused());
    let other = dir.path().join("duplicate");
    assert!(matches!(
        Shard::create_segmented(&other, store.clone(), SHARD),
        Err(Error::Conflict(_))
    ));
    assert!(!other.exists());
    let old = store.snapshot()?;
    let record = shard.append(b"content")?.publish(b"file write")?;
    let address = shard.segment_address(record.extent(), 0, 7)?;
    assert_eq!(address.device, u32::MAX - u32::from(SHARD));
    assert!(is_segment_address(address));
    assert!(!shard.is_unused());
    assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 0);
    let approval = record.approved_extent();
    shard.checkpoint_prefix(approval, approval, |cut| {
        store.transaction(|tx| {
            tx.put(b"test/locator", &address.encode())?;
            cut(tx)
        })?;
        // The new root is readable before the shard advances its in-memory cursor.
        assert!(shard.has_pending()?);
        assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 1);
        assert_eq!(shard.checkpoint_sequence(&old)?, 0);
        Ok(())
    })?;
    assert!(!shard.has_pending()?);
    let current = store.snapshot()?;
    assert_eq!(shard.checkpoint_sequence(&current)?, 1);
    assert!(current.get(b"test/locator")?.is_some());
    assert_eq!(shard.checkpoint_sequence(&old)?, 0);
    assert!(old.get(b"test/locator")?.is_none());
    let foreign = tempfile::tempdir()?;
    let foreign_store = create_pool(foreign.path());
    assert!(matches!(
        shard.checkpoint_sequence(&foreign_store.snapshot()?),
        Err(Error::InvalidArgument(_))
    ));
    drop((old, current, record, shard, store));

    let store = reopen_pool(dir.path());
    assert_eq!(store.get(BINDING)?.as_deref(), Some(b"files".as_slice()));
    let shard = Shard::open_with_frame_verifier(&path, store.clone(), SHARD, verify)?;
    assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 1);
    assert!(!shard.is_unused());
    shard.visit_pending(|_| panic!("checkpointed write must not remain pending"))?;
    let mut observed = [0; 7];
    store.snapshot()?.read_bytes(address, &mut observed)?;
    assert_eq!(&observed, b"content");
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
fn page_segment_reclaim_refuses_pending_approvals_and_keeps_the_open_tail() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&dir.path().join("sector"), store, 4)?;
    let index = Index::with_live_projection(shard)?;
    let expected = [7; PAGE_BYTES];
    index.put(b"sector", &expected)?;
    assert!(matches!(
        index.reclaim_empty_page_segments(),
        Err(Error::Conflict(_))
    ));
    assert_eq!(index.checkpoint(1)?, 1);
    assert_eq!(index.reclaim_empty_page_segments()?, 0);
    let mut observed = [0; PAGE_BYTES];
    assert!(index.read_page_value(b"sector", &mut observed)?);
    assert_eq!(observed, expected);
    Ok(())
}

#[test]
fn local_journal_capacity_wait_is_bounded_and_does_not_reserve_a_slot() -> Result<()> {
    use crate::transaction::Kind;

    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("store"), 64 << 20)?,
        Limits::default(),
    )?;
    let first = store.admit_journal(Kind::Journal)?;
    let second = store.admit_journal(Kind::Journal)?;
    assert_eq!(
        store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
        Some(false)
    );
    assert_eq!(store.activity().journal_waiters, 0);
    thread::scope(|scope| -> Result<()> {
        let waiter = scope.spawn(|| store.wait_for_local_journal_capacity(Duration::from_secs(2)));
        let start = std::time::Instant::now();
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
    let returned = store.admit_journal(Kind::Journal)?;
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
fn partitioned_journal_admission_leaves_one_append_and_no_intake_for_block() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    assert!(store.limit_journal_slots(3, 0).is_err());
    store.limit_journal_slots(1, 0)?;
    let first = store.admit(Kind::Journal)?;
    assert!(matches!(
        store.admit(Kind::Journal),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        store.admit(Kind::Intake),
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
    block.limit_journal_slots(1, 0)?;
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
    let first_intake = first.admit(Kind::Intake)?;
    let second_intake = second.admit(Kind::Intake)?;
    assert!(matches!(
        second.admit(Kind::Intake),
        Err(Error::ResourceExhausted(_))
    ));
    drop(first_intake);
    drop(second.admit(Kind::Intake)?);
    drop(second_intake);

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

#[test]
fn independent_intake_survives_mixed_publication_cuts_and_discards_orphans() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    let verify =
        |record: &Record, _: &Store, read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>| {
            let mut descriptor = [0; 4];
            read(record.payload_bytes() - 4, &mut descriptor)?;
            if &descriptor != b"desc" {
                return Err(corrupt("intake descriptor differs"));
            }
            Ok(())
        };
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented_with_frame_verifier(&path, store.clone(), 0, verify)?;
    let mut intake = shard.try_intake(128)?.expect("empty intake lane");
    intake.push_frames([b"early".as_slice()].into_iter())?;
    assert_eq!(store.activity().journal_appends, 0);
    assert!(shard.try_intake(128)?.is_none());
    assert!(matches!(
        intake.push_frames([&[0; 128][..]].into_iter()),
        Err(Error::InvalidArgument(_))
    ));
    let main_append = shard.append(b"main")?;
    let (sealed_tx, sealed_rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let result = intake
            .push_frames([b" body".as_slice()].into_iter())
            .and_then(|_| intake.seal(b"desc"));
        let _ = sealed_tx.send(result);
    });
    let independently_sealed = sealed_rx.recv_timeout(Duration::from_secs(3));
    let main = main_append.publish(b"main");
    worker.join().unwrap();
    let main = main?;
    assert_eq!(main.sequence(), 1);
    let sealed = independently_sealed.expect("intake waited for the approval writer")?;
    assert_eq!(store.activity().journal_appends, 0);
    let staged = shard.append_intake(sealed)?.publish(b"intake")?;
    assert_eq!(staged.sequence(), 2);
    let staged_extent = staged.extent();
    let staged_address = shard.segment_address(staged_extent, 0, 10)?;
    let last = shard.append(b"last")?.publish(b"last")?;
    assert_eq!(last.sequence(), 3);
    assert!(last.extent().offset < staged_extent.offset);
    let mut orphan = shard
        .try_intake(128)?
        .expect("published intake released its lane");
    orphan.push_frames([b"unapproved bytes".as_slice()].into_iter())?;
    let unapproved_offset = staged.cut.tails[1] | INTAKE_BIT;
    let tail_path = path.join(format!(
        "payload-{:016x}",
        unapproved_offset / crate::SEGMENT_BYTES
    ));
    assert!(tail_path.metadata()?.len() > staged.cut.tails[1]);
    drop(orphan.seal(b"desc")?);
    drop((main, staged, last, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_with_frame_verifier(&path, store.clone(), 0, verify)?;
    let mut pending = Vec::new();
    shard.visit_pending(|record| {
        pending.push((record.sequence(), record.approved_extent()));
        Ok(())
    })?;
    assert_eq!(pending.iter().map(|x| x.0).collect::<Vec<_>>(), [1, 2, 3]);
    let mut result = [0; 10];
    store.read_bytes(staged_address, &mut result)?;
    assert_eq!(&result, b"early body");
    assert_eq!(tail_path.metadata()?.len(), pending[1].1.cut.tails[1]);
    shard.checkpoint_prefix(pending[0].1, pending[2].1, |cut| {
        store.transaction(|tx| {
            tx.put(b"staged", &staged_extent.encode())?;
            cut(tx)
        })
    })?;
    let marker = store.get(&shard.identity.checkpoint_key())?.unwrap();
    assert_eq!(marker.len(), 40);
    assert_eq!(shard.identity.read_cursor(Some(&marker))?, pending[2].1.cut);

    let mut next_intake = shard.try_intake(16)?.expect("recovered intake lane");
    next_intake.push_frames([b"new".as_slice()].into_iter())?;
    let next = shard
        .append_intake(next_intake.seal(b"desc")?)?
        .publish(b"intake")?;
    assert_eq!(next.sequence(), 4);
    assert_eq!(
        next.extent().offset & !INTAKE_BIT,
        pending[1].1.cut.tails[1]
    );
    drop((next, marker, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_with_frame_verifier(&path, store.clone(), 0, verify)?;
    assert_eq!(
        shard.checkpoint(4, |_, record| {
            assert_eq!(record.sequence(), 4);
            Ok(())
        })?,
        1
    );
    store.read_bytes(staged_address, &mut result)?;
    assert_eq!(&result, b"early body");
    Ok(())
}

#[test]
fn parked_intake_excludes_maintenance_without_using_an_append_slot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented_with_frame_verifier(
        &dir.path().join("journal"),
        store.clone(),
        0,
        |_, _, _| Ok(()),
    )?;
    let intake = shard.try_intake(128)?.expect("empty intake lane");
    assert_eq!(store.activity().journal_appends, 0);
    assert!(store.drain(Duration::from_millis(10)).is_err());
    drop(intake);
    store.drain(Duration::from_secs(1))?;
    Ok(())
}

fn create_pool(root: &Path) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(root.join("pool"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

fn reopen_pool(root: &Path) -> Arc<Store> {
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
    let a = Shard::create(&dir.path().join("a"), store.clone(), 0, 4 << 20).unwrap();
    let b = Arc::new(Shard::create(&dir.path().join("b"), store.clone(), 1, 4 << 20).unwrap());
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
    held.publish(b"object a").unwrap();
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

    drop((published, a, b, store));
    let store = reopen_pool(dir.path());
    let a = Shard::open(&dir.path().join("a"), store.clone(), 0).unwrap();
    let b = Shard::open(&dir.path().join("b"), store, 1).unwrap();
    let a_record = a.record(1, 0).unwrap().unwrap();
    let b_record = b.record(1, 0).unwrap().unwrap();
    assert_eq!(a_record.mutation(), b"object a");
    assert_eq!(b_record.mutation(), b"object b");
    let mut a_body = [0; b"still preparing".len()];
    a.read_payload(a_record.extent(), &mut a_body).unwrap();
    assert_eq!(&a_body, b"still preparing");
    read.fill(0);
    b.read_payload(b_record.extent(), &mut read).unwrap();
    assert!(read.iter().all(|&v| v == 5));
}

#[test]
fn payload_hashing_leaves_the_other_node_slot_available() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let first = Shard::create(&dir.path().join("first"), store.clone(), 0, 4 << 20)?;
    let preparing = Shard::create(&dir.path().join("preparing"), store.clone(), 1, 4 << 20)?;
    let independent = Shard::create(&dir.path().join("independent"), store.clone(), 2, 4 << 20)?;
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
                .append_parts_checked(parts, body.len() as u64, false, AppendMode::Buffered)?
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
    let store = create_pool(dir.path());
    let shard = Shard::create(&dir.path().join("shard"), store.clone(), 0, 4 << 20)?;
    store.attach_node_journal_admission(
        store.create_node_journal_admission(8, Duration::from_secs(2))?,
    )?;
    let mut original = [0; 16];
    let original_len = shard.data.read_at(&mut original, HEADER)?;

    thread::scope(|scope| -> Result<()> {
        let first = store.admit(Kind::Journal)?;
        let second = store.admit(Kind::Journal)?;
        let waiting = scope.spawn(|| shard.append(b"must not appear").map(|_| ()));
        let deadline = Instant::now() + Duration::from_secs(3);
        while store.activity().journal_waiters == 0 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let writer_reserved_before_slot = shard.writer.try_lock().is_err();
        shard.fence();
        drop(first);
        assert!(matches!(
            waiting.join().unwrap(),
            Err(Error::OutcomeUnknown(_))
        ));
        drop(second);
        let mut observed = [0; 16];
        assert_eq!(shard.data.read_at(&mut observed, HEADER)?, original_len);
        assert_eq!(observed, original);
        assert!(writer_reserved_before_slot);
        Ok(())
    })
}

#[test]
fn checkpoint_writes_only_the_locator_and_keeps_publication_live() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let path = dir.path().join("shard");
    let shard = Arc::new(Shard::create(&path, store.clone(), 0, 8 << 20).unwrap());
    let first = shard
        .append(b"first body")
        .unwrap()
        .publish(b"first")
        .unwrap();
    let location = first.extent().encode();
    drop(first);
    assert!(store.get(b"first").unwrap().is_none());

    let (started, ready) = mpsc::channel();
    let (release, proceed) = mpsc::channel();
    let worker = shard.clone();
    let checkpointer = thread::spawn(move || {
        worker
            .checkpoint(1, |tx, record| {
                tx.put(record.mutation(), &record.extent().encode())?;
                started.send(()).unwrap();
                proceed.recv().unwrap();
                Ok(())
            })
            .unwrap()
    });
    ready.recv_timeout(Duration::from_secs(3)).unwrap();
    let (out, done) = mpsc::channel();
    let worker = shard.clone();
    let writer = thread::spawn(move || {
        let second = worker
            .append(b"second body")
            .unwrap()
            .publish(b"second")
            .unwrap();
        out.send(second.sequence()).unwrap();
    });
    let result = done.recv_timeout(Duration::from_secs(3));
    release.send(()).unwrap();
    assert_eq!(checkpointer.join().unwrap(), 1);
    writer.join().unwrap();
    assert_eq!(result.expect("publication waited for COW checkpoint"), 2);
    assert_eq!(
        store.get(b"first").unwrap().as_deref(),
        Some(location.as_slice())
    );
    assert!(store.get(b"second").unwrap().is_none());
    assert_eq!(shard.data.metadata().unwrap().len(), PAGE_BYTES as u64 + 21);
    drop(shard);
    drop(store);

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 0).unwrap();
    let first = Extent::decode(&store.get(b"first").unwrap().unwrap()).unwrap();
    let mut body = [0; 10];
    shard.read_payload(first, &mut body).unwrap();
    assert_eq!(&body, b"first body");
    let mut pending = Vec::new();
    shard
        .visit_pending(|r| {
            pending.push(r.sequence());
            Ok(())
        })
        .unwrap();
    assert_eq!(pending, [2]);
}

#[test]
fn crash_after_payload_flush_discards_the_unpublished_tail() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    let first = shard
        .append(b"committed")
        .unwrap()
        .publish(b"first")
        .unwrap();
    let tail = first.cut.tails[0];
    drop(first);
    let unfinished = shard.append(b"durable orphan").unwrap();
    shard.data.sync_data().unwrap();
    assert!(shard.data.metadata().unwrap().len() > tail);
    drop(unfinished);
    drop(shard);
    drop(store);
    let shard = Shard::open(&path, reopen_pool(dir.path()), 0).unwrap();
    assert_eq!(shard.data.metadata().unwrap().len(), tail);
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
fn checkpoint_passes_a_staged_append_on_the_same_shard() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let shard =
        Arc::new(Shard::create(&dir.path().join("shard"), store.clone(), 0, 1 << 20).unwrap());
    shard
        .append(b"first body")
        .unwrap()
        .publish(b"first")
        .unwrap();
    let staged = shard.append(b"second body").unwrap();
    let (out, done) = mpsc::channel();
    let worker = shard.clone();
    let checkpointer = thread::spawn(move || {
        out.send(worker.checkpoint(2, |tx, record| {
            tx.put(record.mutation(), &record.extent().encode())
        }))
        .unwrap();
    });
    let cut = done.recv_timeout(Duration::from_secs(3));
    let second = staged.publish(b"second").unwrap();
    checkpointer.join().unwrap();
    assert_eq!(cut.unwrap().unwrap(), 1);
    assert_eq!(second.sequence(), 2);
    assert!(store.get(b"first").unwrap().is_some());
    assert!(store.get(b"second").unwrap().is_none());
    let mut pending = Vec::new();
    shard
        .visit_pending(|record| {
            pending.push(record.sequence());
            Ok(())
        })
        .unwrap();
    assert_eq!(pending, [2]);
}

#[test]
fn typed_prefix_keeps_an_append_published_after_staging_the_cut() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let path = dir.path().join("shard");
    let shard = Arc::new(Shard::create_segmented(&path, store.clone(), 5)?);
    let first = shard
        .append(b"first body")?
        .publish(b"first")?
        .approved_extent();
    let (staged, marker_staged) = mpsc::channel();
    let (published, append_published) = mpsc::channel();
    let worker = shard.clone();
    let worker_store = store.clone();
    let checkpoint = thread::spawn(move || {
        worker.checkpoint_prefix(first, first, |cut| {
            worker_store.transaction(|tx| {
                tx.put(b"first", &first.extent().encode())?;
                cut(tx)?;
                staged.send(()).unwrap();
                append_published
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
                Ok(())
            })
        })
    });
    marker_staged.recv_timeout(Duration::from_secs(3)).unwrap();
    let second = shard
        .append(b"second body")?
        .publish(b"second")?
        .approved_extent();
    published.send(()).unwrap();
    checkpoint.join().unwrap()?;
    assert_eq!(second.sequence(), 2);

    let assert_cut = |store: &Store, shard: &Shard| -> Result<()> {
        let snapshot = store.snapshot()?;
        assert_eq!(shard.checkpoint_sequence(&snapshot)?, 1);
        let first_extent = Extent::decode(&snapshot.get(b"first")?.unwrap())?;
        assert_eq!(first_extent, first.extent());
        assert!(snapshot.get(b"second")?.is_none());
        let mut pending = None;
        shard.visit_pending(|record| {
            assert!(
                pending
                    .replace((record.sequence(), record.extent()))
                    .is_none()
            );
            assert_eq!(record.mutation(), b"second");
            Ok(())
        })?;
        let (sequence, second_extent) = pending.unwrap();
        assert_eq!(sequence, 2);
        assert_eq!(second_extent, second.extent());
        let mut first_body = [0; 10];
        let mut second_body = [0; 11];
        shard.read_payload(first_extent, &mut first_body)?;
        shard.read_payload(second_extent, &mut second_body)?;
        assert_eq!(&first_body, b"first body");
        assert_eq!(&second_body, b"second body");
        Ok(())
    };
    assert_cut(&store, &shard)?;
    drop((shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 5)?;
    assert_cut(&store, &shard)
}

#[test]
fn failed_live_projection_fences_and_replay_recovers_the_durable_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let path = dir.path().join("shard");
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    let result =
        shard
            .append(b"stable body")
            .unwrap()
            .publish_projecting(b"stable mutation", None, |_| {
                Err(corrupt("projection failed"))
            });
    assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(shard.healthy(), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        shard.append(b"new"),
        Err(Error::OutcomeUnknown(_))
    ));
    drop(shard);
    drop(store);

    let shard = Shard::open(&path, reopen_pool(dir.path()), 0).unwrap();
    let mut records = 0;
    shard
        .visit_pending(|record| {
            assert_eq!(record.mutation(), b"stable mutation");
            let mut bytes = [0; 11];
            shard.read_payload(record.extent(), &mut bytes)?;
            assert_eq!(&bytes, b"stable body");
            records += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(records, 1);
}

#[test]
fn approved_prefix_checks_the_shard_and_the_current_cut() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let path = dir.path().join("a");
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    let other = Shard::create(&dir.path().join("b"), store.clone(), 1, 1 << 20).unwrap();
    let approve = |shard: &Shard, body| {
        shard
            .append(body)
            .unwrap()
            .publish(body)
            .unwrap()
            .approved_extent()
    };
    let first = approve(&shard, b"one");
    let last = approve(&shard, b"two");
    let foreign = approve(&other, b"one");
    for cuts in [(last, last), (first, foreign), (last, first)] {
        assert!(matches!(
            shard.checkpoint_prefix(cuts.0, cuts.1, |_| panic!("invalid checkpoint cut")),
            Err(Error::Corruption(_))
        ));
    }
    drop(shard);
    let shard = Shard::open(&path, store.clone(), 0).unwrap();
    assert!(matches!(
        shard.checkpoint_prefix(first, last, |_| panic!("another owner issued these cuts")),
        Err(Error::Corruption(_))
    ));
    let mut recovered = Vec::new();
    shard
        .visit_pending(|record| {
            recovered.push(record.approved_extent());
            Ok(())
        })
        .unwrap();
    let [first, last] = recovered.as_slice() else {
        panic!("expected two recovered records")
    };
    let [first, last] = [*first, *last];
    shard
        .checkpoint_prefix(first, last, |cut| {
            store.transaction(|tx| {
                tx.put(b"visible", &last.extent().encode())?;
                cut(tx)
            })
        })
        .unwrap();
    assert!(matches!(
        shard.checkpoint_prefix(first, last, |_| panic!("already checkpointed")),
        Err(Error::Corruption(_))
    ));
    drop(shard);
    drop(other);
    drop(store);

    let store = reopen_pool(dir.path());
    let reopened = Shard::open(&path, store.clone(), 0).unwrap();
    reopened
        .visit_pending(|_| panic!("durable cut was not restored"))
        .unwrap();
    let extent = Extent::decode(&store.get(b"visible").unwrap().unwrap()).unwrap();
    let mut data = [0; 3];
    reopened.read_payload(extent, &mut data).unwrap();
    assert_eq!(&data, b"two");
}

#[test]
fn aborted_typed_checkpoint_cannot_retire_approved_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20)?;
    let approval = shard
        .append(b"approved")?
        .publish(b"write")?
        .approved_extent();
    assert!(matches!(
        shard.checkpoint_prefix(approval, approval, |cut| {
            let mut tx = store.begin_write()?;
            cut(&mut tx)?;
            tx.abort()
        }),
        Err(Error::Corruption(_))
    ));
    assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 0);
    drop(shard);
    let shard = Shard::open(&path, store, 0)?;
    let mut extent = None;
    shard.visit_pending(|record| {
        extent = Some(record.extent());
        Ok(())
    })?;
    let mut recovered = [0; 8];
    shard.read_payload(extent.unwrap(), &mut recovered)?;
    assert_eq!(&recovered, b"approved");
    Ok(())
}

#[test]
fn committed_typed_checkpoint_reports_later_failure_as_uncertain() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20)?;
    let approval = shard
        .append(b"approved")?
        .publish(b"write")?
        .approved_extent();
    assert!(matches!(
        shard.checkpoint_prefix(approval, approval, |cut| {
            store.transaction(|tx| {
                tx.put(b"visible", b"approved")?;
                cut(tx)
            })?;
            Err(Error::Conflict("caller cleanup failed".into()))
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(shard.has_pending().is_err());
    drop(shard);
    let shard = Shard::open(&path, store.clone(), 0)?;
    assert!(!shard.has_pending()?);
    assert_eq!(
        store.get(b"visible")?.as_deref(),
        Some(b"approved".as_slice())
    );
    Ok(())
}

#[test]
fn one_torn_publication_page_preserves_the_payload_and_missing_payload_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    let extent = shard
        .append(b"published")
        .unwrap()
        .publish(b"mutation")
        .unwrap()
        .extent();
    shard.log.write_all_at(b"torn", offsets(1)[0]).unwrap();
    shard.log.sync_data().unwrap();
    drop(shard);
    let shard = Shard::open(&path, store.clone(), 0).unwrap();
    let mut read = [0; 9];
    shard.read_payload(extent, &mut read).unwrap();
    assert_eq!(&read, b"published");
    shard.data.set_len(PAGE_BYTES as u64).unwrap();
    shard.data.sync_all().unwrap();
    drop(shard);
    assert!(matches!(
        Shard::open(&path, store, 0),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn proof_only_reads_coalesce_adjacent_copies_with_the_existing_transfer_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let path = dir.path().join("journal");
    let verify: FrameVerifier = |_, _, _| Ok(());
    let shard = Shard::create_segmented_with_frame_verifier(&path, store.clone(), 0, verify)?;
    // Keep exercising the original full-copy read path and its old on-disk header.
    shard.log.set_len(LOG_LENGTH)?;
    shard
        .log
        .write_all_at(&shard.identity.encode(SEGMENTED_LOG_MAGIC), 0)?;
    shard.log.sync_all()?;
    drop(shard);
    drop(store);
    let mut shard = Shard::open_with_frame_verifier(&path, reopen_pool(dir.path()), 0, verify)?;
    let prior = shard.append_proof_only()?.publish(b"first")?;
    let newest = shard.append_proof_only()?.publish(b"second")?;
    let approved = newest.approved_extent();
    for (transfer, operations) in [(2 * PAGE_BYTES, 1), (PAGE_BYTES, 2)] {
        shard.log.isolate_queue_for_test(transfer)?;
        shard.with_approved_mutation(approved, |body| {
            assert_eq!(body, b"second");
            Ok(())
        })?;
        let reads = shard.log.queue_stats().unwrap().by_op[crate::device::IoOp::Read as usize];
        assert_eq!(reads.operations, operations);
        assert_eq!(reads.completed_bytes, 2 * HEADER);
    }

    let sequence = approved.sequence();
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
            .read(&shard.log, offsets(1)[0], shard.identity, shard.owner, 0)?
            .is_none()
    );
    assert!(
        shard
            .compact_proof
            .as_ref()
            .unwrap()
            .read(
                &shard.log,
                compact_offset(2),
                shard.identity,
                shard.owner,
                0,
            )?
            .is_none()
    );
    assert_eq!(
        shard.with_approved_mutation(first.approved_extent(), |bytes| Ok(bytes.len()))?,
        limit
    );
    assert_eq!(
        shard.with_approved_mutation(second.approved_extent(), |bytes| Ok(bytes.len()))?,
        limit + 1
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
    assert_eq!(shard.try_publication_sequences(), Some((2, 0)));
    assert_eq!(shard.record(1, 0)?.unwrap().mutation(), small);
    assert_eq!(shard.record(2, 0)?.unwrap().mutation(), large);
    for _ in 2..SLOTS {
        shard.append(b"fill")?.publish(&small)?;
    }
    assert_eq!(
        shard.checkpoint(SLOTS as usize, |_, _| Ok(()))?,
        SLOTS as usize
    );
    let third = shard.append(b"full over compact")?.publish(&large)?;
    let fourth = shard.append(b"compact over full")?.publish(&small)?;
    assert_eq!(
        shard.with_approved_mutation(third.approved_extent(), |bytes| Ok(bytes.len()))?,
        limit + 1
    );
    assert_eq!(
        shard.with_approved_mutation(fourth.approved_extent(), |bytes| Ok(bytes.len()))?,
        limit
    );
    drop((third, fourth, shard, store));
    let shard = Shard::open(&path, reopen_pool(root), 0)?;
    assert_eq!(shard.try_publication_sequences(), Some((SLOTS + 2, SLOTS)));
    assert_eq!(shard.record(SLOTS + 1, SLOTS)?.unwrap().mutation(), large);
    assert_eq!(shard.record(SLOTS + 2, SLOTS)?.unwrap().mutation(), small);
    Ok(())
}

#[test]
fn a_checkpoint_failure_cannot_release_slots_and_reuse_preserves_the_live_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    for n in 1..=SLOTS {
        assert_eq!(
            shard
                .append(b"body")
                .unwrap()
                .publish(b"entry")
                .unwrap()
                .sequence(),
            n
        );
    }
    assert!(matches!(
        shard.append(b"would overwrite"),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        shard.checkpoint(1, |tx, _| {
            tx.put(b"never visible", b"uncommitted")?;
            Err(Error::Conflict(
                "injected checkpoint callback failure".into(),
            ))
        }),
        Err(Error::Conflict(_))
    ));
    assert!(store.get(b"never visible").unwrap().is_none());
    assert!(matches!(
        shard.append(b"still full"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        shard
            .checkpoint(1, |tx, r| tx.put(b"extent", &r.extent().encode()))
            .unwrap(),
        1
    );
    let old = page_at(&shard.log, offsets(1)[1]).unwrap();
    let next = shard
        .append(b"after wrap")
        .unwrap()
        .publish(b"next")
        .unwrap();
    assert_eq!(next.sequence(), SLOTS + 1);
    let extent = next.extent();
    drop(next);
    // Crash during slot reuse can leave the checkpointed copy beside the newer copy.
    shard.log.write_all_at(&old, offsets(1)[1]).unwrap();
    shard.log.sync_data().unwrap();
    drop(shard);
    drop(store);

    let reopened = Shard::open(&path, reopen_pool(dir.path()), 0).unwrap();
    let mut seq = Vec::new();
    reopened
        .visit_pending(|r| {
            seq.push(r.sequence());
            Ok(())
        })
        .unwrap();
    assert_eq!(seq, (2..=SLOTS + 1).collect::<Vec<_>>());
    let mut read = [0; 10];
    reopened.read_payload(extent, &mut read).unwrap();
    assert_eq!(&read, b"after wrap");
}

#[test]
fn recovery_refuses_a_gap_in_live_certificates_and_shard_rebinding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create(&path, store.clone(), 0, 1 << 20).unwrap();
    assert!(matches!(
        Shard::create(&dir.path().join("another"), store.clone(), 0, 1 << 20),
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
fn indexed_reads_merge_updates_and_tombstones_with_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::new(Shard::create(&path, store.clone(), 0, 1 << 20).unwrap());
    index.put(b"b", b"old").unwrap();
    index.put(b"c", b"third").unwrap();
    index.put(b"d", b"delete me").unwrap();
    assert_eq!(index.checkpoint(3).unwrap(), 3);
    let generation = store.generation().unwrap();
    index.put(b"a", b"").unwrap();
    index.put(b"b", b"new").unwrap();
    index.delete(b"d").unwrap();
    index.put(b"e", b"last").unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    assert!(index.get(b"d").unwrap().is_none());
    let mut body = [0; 3];
    index
        .read(index.get(b"b").unwrap().unwrap(), &mut body)
        .unwrap();
    assert_eq!(&body, b"new");
    let first = index.scan(None, 2).unwrap();
    assert_eq!(
        first
            .entries()
            .iter()
            .map(|(key, _)| key.as_slice())
            .collect::<Vec<_>>(),
        [b"a".as_slice(), b"b"]
    );
    let next = index.scan(Some(&first.entries()[1].0), 2).unwrap();
    assert_eq!(
        next.entries()
            .iter()
            .map(|(key, _)| key.as_slice())
            .collect::<Vec<_>>(),
        [b"c".as_slice(), b"e"]
    );
    assert!(store.budget_stats().peak_bytes <= store.limits().memory_bytes);
    drop(first);
    drop(next);
    drop(index);
    drop(store);

    let index = Index::new(Shard::open(&path, reopen_pool(dir.path()), 0).unwrap());
    assert_eq!(index.checkpoint(4).unwrap(), 4);
    let page = index.scan(None, 8).unwrap();
    let keys = page
        .entries()
        .iter()
        .map(|(key, _)| key.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(keys, [b"a".as_slice(), b"b", b"c", b"e"]);
    index
        .read(index.get(b"a").unwrap().unwrap(), &mut [])
        .unwrap();
}

#[test]
fn paired_index_approval_reopens_both_ranges_after_a_torn_copy() -> Result<()> {
    use std::os::unix::fs::FileExt;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::new(Shard::create(&path, store.clone(), 0, 1 << 20)?);
    let [first, second] = [[7; PAGE_BYTES], [9; PAGE_BYTES]];
    assert!(index.put_pair([(b"x", &first), (b"x", &second)]).is_err());
    assert_eq!(
        index
            .put_pair([(b"y", &first), (b"x", &second)])?
            .sequence(),
        1
    );
    let log = OpenOptions::new()
        .write(true)
        .open(path.join("publication"))?;
    log.write_all_at(b"torn", offsets(1)[0])?;
    log.sync_data()?;
    drop((log, index, store));

    let store = reopen_pool(dir.path());
    let payload = OpenOptions::new().write(true).open(path.join("payload"))?;
    let last_byte = payload.metadata()?.len() - 1;
    payload.set_len(last_byte)?;
    payload.sync_data()?;
    assert!(matches!(
        Shard::open(&path, store.clone(), 0),
        Err(Error::Corruption(_))
    ));
    payload.write_all_at(&[9], last_byte)?;
    payload.sync_data()?;
    drop(payload);
    let index = Index::new(Shard::open(&path, store.clone(), 0)?);
    let mut observed = [0; PAGE_BYTES];
    for (key, expected) in [(b"y", first), (b"x", second)] {
        index.read(index.get(key)?.unwrap(), &mut observed)?;
        assert_eq!(observed, expected);
    }
    assert_eq!(index.scan(None, 1)?.entries()[0].0, b"x");
    assert_eq!(index.checkpoint(1)?, 1);
    drop((index, store));

    let store = reopen_pool(dir.path());
    let index = Index::new(Shard::open(&path, store, 0)?);
    for (key, expected) in [(b"y", first), (b"x", second)] {
        index.read(index.get(key)?.unwrap(), &mut observed)?;
        assert_eq!(observed, expected);
    }
    index.delete(b"x")?;
    assert!(index.get(b"x")?.is_none());
    assert!(index.get(b"y")?.is_some());
    Ok(())
}

#[test]
fn paired_checkpoint_over_budget_leaves_the_whole_prefix_live() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 4,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("pool"), 64 << 20)?,
        limits,
    )?);
    let index = Index::with_live_projection(Shard::create(
        &dir.path().join("index"),
        store.clone(),
        0,
        1 << 20,
    )?)?;
    index.put_pair([(b"a", b"1"), (b"b", b"2")])?;
    index.put_pair([(b"c", b"3"), (b"d", b"4")])?;
    let generation = store.generation()?;
    assert!(matches!(
        index.checkpoint_projected(2),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(store.generation()?, generation);
    assert_eq!(index.scan(None, 4)?.entries().len(), 4);
    assert_eq!(index.checkpoint_projected(1)?, 1);
    assert_eq!(index.checkpoint_projected(1)?, 1);
    Ok(())
}

#[test]
fn complete_projection_preserves_overwrites_and_tombstones_after_checkpoint_fault() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create_segmented(&path, store.clone(), 0)?)?;
    index.put_pair([(b"a", b"old"), (b"b", b"obsolete")])?;
    assert_eq!(index.checkpoint_projected(1)?, 1);
    index.put_pair([(b"a", b"intermediate"), (b"b", b"obsolete again")])?;
    let latest = index.put(b"a", b"latest")?.extent();
    index.delete(b"b")?;
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
    }
    assert!(index.checkpoint_projected(3).is_err());
    drop((index, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store.clone(), 0)?)?;
    assert_eq!(index.pending_approvals()?, 3);
    assert_eq!(index.get(b"a")?, Some(latest));
    assert!(index.get(b"b")?.is_none());
    // A previously populated window can exceed the new checkpoint limit.
    assert_eq!(index.checkpoint_projected(2)?, 2);
    assert_eq!(index.pending_approvals()?, 1);
    assert_eq!(index.get(b"a")?, Some(latest));
    assert!(index.get(b"b")?.is_none());
    assert_eq!(index.checkpoint_projected(2)?, 1);
    drop((index, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store, 0)?)?;
    assert_eq!(index.pending_approvals()?, 0);
    assert!(index.get(b"b")?.is_none());
    let mut body = [0; 6];
    index.read(index.get(b"a")?.unwrap(), &mut body)?;
    assert_eq!(&body, b"latest");
    Ok(())
}

#[test]
fn full_window_checkpoints_final_values_once_and_reopens_at_the_new_cut() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create_segmented(&path, store.clone(), 0)?)?;
    for _ in 0..SLOTS - 2 {
        index.put_pair([(b"live", b"old"), (b"removed", b"old")])?;
    }
    let latest = index.put(b"live", b"new")?.extent();
    assert_eq!(index.try_checkpoint_full_window()?, None);
    index.delete(b"removed")?;
    let writer = store.begin_write()?;
    assert!(matches!(
        index.try_checkpoint_full_window(),
        Err(Error::ResourceExhausted(_))
    ));
    writer.abort()?;
    assert_eq!(index.pending_approvals()?, SLOTS);
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
    }
    assert!(index.try_checkpoint_full_window().is_err());
    drop((index, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store.clone(), 0)?)?;
    assert_eq!(index.pending_approvals()?, SLOTS);
    assert_eq!(index.get(b"live")?, Some(latest));
    assert!(index.get(b"removed")?.is_none());
    let generation = store.generation()?;
    assert_eq!(index.try_checkpoint_full_window()?, Some(SLOTS as usize));
    assert_eq!(store.generation()?, generation + 1);
    drop((index, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store, 0)?)?;
    assert_eq!(index.pending_approvals()?, 0);
    assert!(index.get(b"removed")?.is_none());
    assert_eq!(index.get(b"live")?, Some(latest));
    let mut body = [0; 3];
    index.read(latest, &mut body)?;
    assert_eq!(&body, b"new");
    Ok(())
}

#[test]
fn full_window_respects_the_existing_write_budget_and_leaves_the_prefix_live() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("pool"), 64 << 20)?,
        Limits {
            max_write_operations: 8,
            ..Limits::default()
        },
    )?);
    let index = Index::with_live_projection(Shard::create_segmented(
        &dir.path().join("index"),
        store.clone(),
        0,
    )?)?;
    for n in 0..SLOTS {
        index.put(&[n as u8], b"value")?;
    }
    let before = store.generation()?;
    assert_eq!(index.try_checkpoint_full_window()?, None);
    assert_eq!(store.generation()?, before);
    assert_eq!(index.pending_approvals()?, SLOTS);
    assert_eq!(index.checkpoint(3)?, 3);
    assert_eq!(index.pending_approvals()?, SLOTS - 3);
    assert!(index.get(&[0])?.is_some());
    assert!(index.get(&[(SLOTS - 1) as u8])?.is_some());
    Ok(())
}

#[test]
fn projected_checkpoint_pins_its_cut_without_blocking_new_approvals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create_segmented(&path, store.clone(), 0)?)?;
    index.put(b"hot", b"old")?;
    let plan = index.prepare_projected_checkpoint(32)?.unwrap();
    let writer = store.begin_write()?;
    assert!(matches!(
        index.commit_projected_checkpoint(&plan, Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(index.pending_approvals()?, 1);
    let latest = thread::scope(|threads| -> Result<Extent> {
        let checkpoint =
            threads.spawn(|| index.commit_projected_checkpoint(&plan, Duration::from_secs(2)));
        let deadline = Instant::now() + Duration::from_secs(1);
        while store.activity().write_waiters == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let queued = store.activity().write_waiters == 1;
        let (send, done) = mpsc::channel();
        let index = &index;
        // Observe the new publication while the original COW writer is held.
        threads.spawn(move || {
            let _ = send.send(index.put(b"hot", b"new").map(|r| r.extent()));
        });
        let published = done.recv_timeout(Duration::from_secs(1));
        writer.abort()?;
        assert!(queued, "checkpoint did not wait for the COW writer");
        let latest = published.expect("approval was blocked by the checkpoint")?;
        assert_eq!(checkpoint.join().unwrap()?, 1);
        Ok(latest)
    })?;
    assert_eq!(index.pending_approvals()?, 1);
    assert_eq!(index.get(b"hot")?, Some(latest));
    assert!(matches!(
        index.commit_projected_checkpoint(&plan, Duration::ZERO),
        Err(Error::Conflict(_))
    ));
    drop(plan);
    drop((index, store));

    let index = Index::with_live_projection(Shard::open(&path, reopen_pool(dir.path()), 0)?)?;
    let mut body = [0; 3];
    index.read(index.get(b"hot")?.unwrap(), &mut body)?;
    assert_eq!(&body, b"new");
    Ok(())
}

#[test]
fn ordered_checkpoint_checks_approval_pages_before_waiting_for_store_writer() -> Result<()> {
    use std::os::unix::fs::FileExt;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create(&path, store.clone(), 0, 1 << 20)?)?;
    for body in [b"old", b"cut", b"new"] {
        index.put(b"key", body)?;
    }
    let writer = store.begin_write()?;
    let plan = index.prepare_checkpoint_prefix(2)?.unwrap();
    assert!(matches!(
        index.commit_projected_checkpoint(&plan, Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    let log = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.join("publication"))?;
    let mut saved = [[0; 4]; 2];
    for (offset, prefix) in offsets(1).into_iter().zip(&mut saved) {
        log.read_exact_at(prefix, offset)?;
        log.write_all_at(b"bad!", offset)?;
    }
    log.sync_data()?;
    assert!(matches!(index.checkpoint(2), Err(Error::Corruption(_))));
    assert_eq!(index.pending_approvals()?, 3);
    writer.abort()?;
    assert_eq!(index.commit_projected_checkpoint(&plan, Duration::ZERO)?, 2);
    assert_eq!(index.pending_approvals()?, 1);
    let mut body = [0; 3];
    index.read(index.get(b"key")?.unwrap(), &mut body)?;
    assert_eq!(&body, b"new");
    for (offset, prefix) in offsets(1).into_iter().zip(&saved) {
        log.write_all_at(prefix, offset)?;
    }
    log.sync_data()?;
    drop((log, index, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store, 0)?)?;
    index.read(index.get(b"key")?.unwrap(), &mut body)?;
    assert_eq!(&body, b"new");
    Ok(())
}

#[test]
fn projected_index_replays_overwrite_and_delete_then_crosses_a_checkpoint() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create(&path, store.clone(), 0, 1 << 20)?)?;
    assert!(matches!(
        index.put(&[1; 65], b"body"),
        Err(Error::InvalidArgument(_))
    ));
    index.put_pair([(b"one", b"old"), (b"two", b"two")])?;
    assert_eq!(index.checkpoint(1)?, 1);
    index.put(b"one", b"new")?;
    index.delete(b"two")?;
    drop((index, store));
    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store.clone(), 0)?)?;
    store.enable_device_queue()?;
    let reads = || -> Result<u64> {
        Ok(store
            .device_io_stats()?
            .iter()
            .map(|d| d.by_op[crate::device::IoOp::Read as usize].operations)
            .sum())
    };
    let baseline = reads()?;
    let hit = index.get(b"one")?.unwrap();
    assert!(index.get(b"two")?.is_none());
    assert_eq!(reads()?, baseline);
    let mut body = [0; 3];
    index.read(hit, &mut body)?;
    assert!(reads()? > baseline);
    assert_eq!(&body, b"new");
    assert_eq!(index.scan(None, 2)?.entries().len(), 1);
    assert_eq!(index.checkpoint(1)?, 1);
    assert_eq!(index.get(b"one")?, Some(hit));
    assert!(index.get(b"two")?.is_none());
    assert_eq!(index.checkpoint(1)?, 1);
    assert_eq!(index.get(b"one")?, Some(hit));
    assert!(index.get(b"two")?.is_none());
    Ok(())
}

#[test]
fn projected_index_prunes_a_full_window_and_reuses_its_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create(
        &dir.path().join("index"),
        store.clone(),
        0,
        1 << 20,
    )?)?;
    let reserved = store.budget_stats();
    for n in 0..SLOTS {
        index.put_pair([(&[0, n as u8], b"a"), (&[1, n as u8], b"b")])?;
    }
    assert!(matches!(
        index.put(b"too many", b"c"),
        Err(Error::ResourceExhausted(_))
    ));
    for n in 0..SLOTS {
        assert_eq!(index.checkpoint(1)?, 1);
        index.put_pair([(&[2, n as u8], b"c"), (&[3, n as u8], b"d")])?;
        assert!(index.get(&[0, n as u8])?.is_some());
        assert!(index.get(&[3, n as u8])?.is_some());
    }
    let final_stats = store.budget_stats();
    assert_eq!(
        final_stats.used_bytes - final_stats.cache_bytes,
        reserved.used_bytes - reserved.cache_bytes
    );
    Ok(())
}

#[test]
fn projected_reads_never_lose_acknowledged_keys_during_concurrent_checkpoint() -> Result<()> {
    use std::sync::atomic::AtomicU8;

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let index =
        Index::with_live_projection(Shard::create(&dir.path().join("index"), store, 0, 1 << 20)?)?;
    index.put_pair([(b"a", &[0]), (b"b", &[0])])?;
    let acknowledged = AtomicU8::new(0);
    let finished = AtomicBool::new(false);
    thread::scope(|threads| -> Result<()> {
        let producer = threads.spawn(|| -> Result<()> {
            let result = (|| {
                for version in 1..=32 {
                    index.put_pair([(b"a", &[version]), (b"b", &[version])])?;
                    acknowledged.store(version, Ordering::Release);
                }
                Ok(())
            })();
            finished.store(true, Ordering::Release);
            result
        });
        let checkpoint = threads.spawn(|| -> Result<()> {
            loop {
                match index.checkpoint(4) {
                    Ok(0) if finished.load(Ordering::Acquire) => break,
                    Ok(0) => thread::yield_now(),
                    Ok(_) => {}
                    Err(Error::ResourceExhausted(message))
                        if message == "shard checkpoint is busy" =>
                    {
                        thread::yield_now()
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        });
        loop {
            let version = acknowledged.load(Ordering::Acquire);
            let mut value = [0];
            for key in [b"a", b"b"] {
                index.read(index.get(key)?.unwrap(), &mut value)?;
                assert!(value[0] >= version);
            }
            // Scan captures one publication cut even while get advances to a later cut.
            let entries = index.scan(None, 2)?;
            let mut pair = [[0], [0]];
            assert_eq!(entries.entries().len(), 2);
            for ((_, extent), body) in entries.entries().iter().zip(&mut pair) {
                index.read(*extent, body)?;
            }
            assert_eq!(pair[0], pair[1]);
            assert!(pair[0][0] >= version);
            if finished.load(Ordering::Acquire) {
                break;
            }
        }
        producer.join().unwrap()?;
        checkpoint.join().unwrap()?;
        Ok(())
    })?;
    Ok(())
}

#[test]
fn checkpoint_fault_reopens_with_the_matching_cursor_and_index_root() {
    use crate::device::{FaultAction, FaultInjection};
    fn fixture(root: &Path) -> (Arc<Store>, Shard) {
        let store = create_pool(root);
        let shard = Shard::create(&root.join("shard"), store.clone(), 0, 1 << 20).unwrap();
        shard
            .append(b"acknowledged body")
            .unwrap()
            .publish(b"key")
            .unwrap();
        (store, shard)
    }
    let measured = tempfile::tempdir().unwrap();
    let (store, shard) = fixture(measured.path());
    {
        let mut tx = store.begin_write().unwrap();
        tx.inject_fault(None).unwrap();
        tx.abort().unwrap();
    }
    let apply = |tx: &mut Transaction<'_>, record: &Record| {
        tx.put(record.mutation(), &record.extent().encode())
    };
    assert_eq!(shard.checkpoint(1, apply).unwrap(), 1);
    drop(shard);
    store.drain(Duration::from_secs(1)).unwrap();
    let events = store.maintenance(|m| Ok(m.group().io_events())).unwrap() - 7;
    // First fail after the combined payload/root sync, then after the last witness sync.
    for (event, durable_cut) in [(events - 4, false), (events, true)] {
        let dir = tempfile::tempdir().unwrap();
        let (store, shard) = fixture(dir.path());
        {
            let mut tx = store.begin_write().unwrap();
            tx.inject_fault(Some(FaultInjection {
                event,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
            tx.abort().unwrap();
        }
        assert!(shard.checkpoint(1, apply).is_err());
        assert!(matches!(
            shard.append(b"cannot follow unknown checkpoint"),
            Err(Error::OutcomeUnknown(_))
        ));
        drop(shard);
        drop(store);

        let store = reopen_pool(dir.path());
        let shard = Shard::open(&dir.path().join("shard"), store.clone(), 0).unwrap();
        assert_eq!(store.get(b"key").unwrap().is_some(), durable_cut);
        assert_eq!(
            shard.checkpoint(1, apply).unwrap(),
            usize::from(!durable_cut)
        );
        let extent = Extent::decode(&store.get(b"key").unwrap().unwrap()).unwrap();
        let mut body = [0; 17];
        shard.read_payload(extent, &mut body).unwrap();
        assert_eq!(&body, b"acknowledged body");
    }
}

#[test]
fn drain_waits_for_admitted_publications_and_closes_new_append_admission() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let a = Shard::create(&dir.path().join("a"), store.clone(), 0, 1 << 20).unwrap();
    let b = Shard::create(&dir.path().join("b"), store.clone(), 1, 1 << 20).unwrap();
    let c = Shard::create(&dir.path().join("c"), store.clone(), 2, 1 << 20).unwrap();
    let first = a.append(b"a").unwrap();
    let second = b.append(b"b").unwrap();
    assert_eq!(store.activity().journal_appends, 2);
    assert!(matches!(
        c.append(b"no additional worker"),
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
    drop((a, b, c, store));

    let store = reopen_pool(dir.path());
    for (path, id, key) in [("a", 0, b"first".as_slice()), ("b", 1, b"second")] {
        let shard = Shard::open(&dir.path().join(path), store.clone(), id).unwrap();
        let mut count = 0;
        shard
            .visit_pending(|record| {
                assert_eq!(record.mutation(), key);
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 1);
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
    assert_eq!(shard.checkpoint(64, |_, _| Ok(()))?, 64);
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
fn proof_only_reopens_at_an_exact_segment_boundary_without_allocating_payload() -> Result<()> {
    fn verify(
        record: &Record,
        _store: &Store,
        _read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        if !record.is_framed() || record.payload_bytes() != 0 || record.mutation() != b"reuse" {
            return Err(corrupt("invalid test reuse proof"));
        }
        Ok(())
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proof-only");
    let store = create_pool(dir.path());
    let legacy = Shard::create(&dir.path().join("legacy"), store.clone(), 1, 1 << 20)?;
    assert!(matches!(
        legacy.append_proof_only(),
        Err(Error::InvalidArgument(_))
    ));
    let plain = Shard::create_segmented(&dir.path().join("plain"), store.clone(), 3)?;
    assert!(matches!(
        plain.append_proof_only(),
        Err(Error::InvalidArgument(_))
    ));
    drop((legacy, plain));

    let shard = Shard::create_segmented_with_frame_verifier(&path, store.clone(), 2, verify)?;
    let first_path = path.join("payload-0000000000000000");
    let next_path = path.join("payload-0000000000000001");
    drop(shard.append_proof_only()?);
    let first = shard.append_proof_only()?.publish(b"reuse")?;
    assert_eq!(first.sequence(), 1);
    assert_eq!(shard.committed_payload_tail(), HEADER);
    assert!(!first_path.exists());

    // Seed a certified segment-end cut without allocating 64 MiB of unused fixture data.
    let file = shard.segments.as_ref().unwrap().append_file(HEADER)?;
    file.set_len(crate::SEGMENT_BYTES)?;
    file.sync_data()?;
    store.transaction(|tx| {
        shard.identity.put_cursor(
            tx,
            Cursor {
                sequence: first.sequence(),
                tails: [crate::SEGMENT_BYTES, HEADER],
            },
        )
    })?;
    drop((file, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_with_frame_verifier(&path, store.clone(), 2, verify)?;
    let reused = shard.append_proof_only()?.publish(b"reuse")?;
    assert_eq!(reused.sequence(), 2);
    assert_eq!(reused.extent().offset, crate::SEGMENT_BYTES);
    assert_eq!(shard.committed_payload_tail(), crate::SEGMENT_BYTES);
    assert_eq!(fs::metadata(&first_path)?.len(), crate::SEGMENT_BYTES);
    assert!(!next_path.exists());
    drop((shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_with_frame_verifier(&path, store.clone(), 2, verify)?;
    assert_eq!(shard.committed_payload_tail(), crate::SEGMENT_BYTES);
    assert!(!next_path.exists());
    let mut pending = 0;
    shard.visit_pending(|record| {
        assert_eq!(record.sequence(), 2);
        assert_eq!(record.approved_extent().extent(), reused.extent());
        pending += 1;
        Ok(())
    })?;
    assert_eq!(pending, 1);
    let body = shard.append(b"next")?.publish(b"data")?;
    assert_eq!(body.sequence(), 3);
    assert_eq!(body.extent().offset, crate::SEGMENT_BYTES + HEADER);
    assert_eq!(fs::metadata(&next_path)?.len(), HEADER + 4);

    shard.append_proof_only()?.publish(b"invalid proof")?;
    drop((shard, store));
    let store = reopen_pool(dir.path());
    assert!(matches!(
        Shard::open_with_frame_verifier(&path, store, 2, verify),
        Err(Error::Corruption(message)) if message == "invalid test reuse proof"
    ));
    Ok(())
}

#[test]
fn empty_index_edit_preserves_the_segment_cut_without_creating_payload() -> Result<()> {
    use std::os::unix::fs::FileExt;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create_segmented(&path, store.clone(), 0)?)?;
    index.put(b"old", b"body")?;
    assert_eq!(index.checkpoint_projected(1)?, 1);
    drop((index, store));

    // Preserve the old record and seed its certified payload tail at the segment boundary.
    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store.clone(), 0)?;
    let first = shard.segments.as_ref().unwrap().append_file(HEADER)?;
    first.set_len(crate::SEGMENT_BYTES)?;
    first.sync_data()?;
    store.transaction(|tx| {
        shard.identity.put_cursor(
            tx,
            Cursor {
                sequence: 1,
                tails: [crate::SEGMENT_BYTES, HEADER],
            },
        )
    })?;
    drop((first, shard, store));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store.clone(), 0)?)?;
    index.delete(b"old")?;
    assert!(index.get(b"old")?.is_none());
    let next = path.join("payload-0000000000000001");
    assert!(!next.exists());
    drop((index, store));

    let proof = fs::OpenOptions::new()
        .write(true)
        .open(path.join("publication"))?;
    proof.write_all_at(b"torn", offsets(2)[0])?;
    proof.sync_data()?;
    drop(proof);
    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store, 0)?;
    let tail = crate::SEGMENT_BYTES + HEADER;
    assert_eq!(shard.committed_payload_tail(), tail);
    assert!(!next.exists());
    shard.visit_pending(|record| {
        assert_eq!(record.sequence(), 2);
        assert_eq!(record.mutation(), b"\x02old");
        assert!(!record.is_framed());
        assert_eq!(record.extent().offset, tail);
        assert_eq!(record.payload_bytes(), 0);
        assert_eq!(record.extent().hash(), *blake3::hash(b"").as_bytes());
        Ok(())
    })?;
    let index = Index::with_live_projection(shard)?;
    assert!(index.get(b"old")?.is_none());
    let data = index.put(b"next", b"data")?;
    assert_eq!(data.extent().offset, tail);
    assert_eq!(fs::metadata(next)?.len(), HEADER + 4);
    Ok(())
}

#[test]
fn empty_index_edit_proof_failure_fences_and_closed_store_rejects() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("index");
    let store = create_pool(dir.path());
    let index = Index::with_live_projection(Shard::create(&path, store.clone(), 0, 1 << 20)?)?;
    index.put(b"old", b"body")?;
    drop(index);
    let mut shard = Shard::open(&path, store, 0)?;
    let read_only = IoFile::new(fs::File::open(path.join("publication"))?);
    let locked_log = std::mem::replace(&mut shard.log, read_only);
    let index = Index::with_live_projection(shard)?;
    assert!(matches!(
        index.delete(b"old"),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        index.delete(b"old"),
        Err(Error::OutcomeUnknown(_))
    ));
    drop((index, locked_log));

    let store = reopen_pool(dir.path());
    let index = Index::with_live_projection(Shard::open(&path, store.clone(), 0)?)?;
    let mut output = [0; 4];
    index.read(index.get(b"old")?.unwrap(), &mut output)?;
    assert_eq!(&output, b"body");
    store.drain(std::time::Duration::from_secs(1))?;
    assert!(matches!(
        index.delete(b"old"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(store.activity().journal_appends, 0);
    Ok(())
}

#[test]
fn unsealed_paired_append_has_no_decision_and_recovery_reuses_only_its_tail() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("shard");
    let store = create_pool(dir.path());
    let shard = Shard::create_segmented(&path, store.clone(), 0)?;
    let previous = shard.append(b"stable")?.publish(b"old")?.extent();
    let append = shard.append_frame_pair([
        (b"first".as_slice(), std::iter::once(b"-body".as_slice())),
        (b"second".as_slice(), std::iter::once(b"-body".as_slice())),
    ])?;
    drop(append);
    drop(shard);
    drop(store);

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store, 0)?;
    let mut sequences = Vec::new();
    shard.visit_pending(|record| {
        sequences.push(record.sequence());
        Ok(())
    })?;
    assert_eq!(sequences, [1]);
    let mut old = [0; 6];
    shard.read_payload(previous, &mut old)?;
    assert_eq!(&old, b"stable");
    let appended = shard.append(b"replacement")?.publish(b"new")?;
    assert_eq!(appended.sequence(), 2);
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
        .publish(b"\x01old")?
        .extent();
    let staged = shard.append_single_transfer(&[5; PAGE_BYTES])?;
    assert!(staged.payload_stable);
    let offset = staged.offset;
    drop(staged);
    drop((shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open(&path, store, 0)?;
    let index = Index::with_live_projection(shard)?;
    assert_eq!(index.pending_approvals()?, 1);
    let new = index.put(b"new", &[7; PAGE_BYTES])?.extent();
    assert_eq!(new.offset, offset);
    let mut page = [0; PAGE_BYTES];
    assert!(index.read_page_value(b"old", &mut page)?);
    assert_eq!(page, [3; PAGE_BYTES]);
    assert_eq!(index.get(b"old")?, Some(old));
    assert!(index.read_page_value(b"new", &mut page)?);
    assert_eq!(page, [7; PAGE_BYTES]);
    Ok(())
}

#[test]
fn single_transfer_path_buffers_a_payload_larger_than_the_device_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    let store = create_pool(dir.path());
    let mut shard = Shard::create(&path, store.clone(), 0, 64 * HEADER)?;
    shard.data.isolate_queue_for_test(PAGE_BYTES)?;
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

#[test]
fn late_second_body_keeps_the_first_offset_and_declines_a_segment_crossing() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_pool(dir.path());
    let path = dir.path().join("journal");
    let verifier: FrameVerifier = |record, _, read| {
        assert_eq!(record.payload_bytes(), 4);
        let mut bytes = [0; 4];
        read(0, &mut bytes)?;
        assert_eq!(&bytes, b"ABCD");
        Ok(())
    };
    let shard =
        Shard::create_segmented_with_frame_verifier(&path, store.clone(), 0, verifier).unwrap();
    let follower_id = shard.next_operation_id_for_part(1).unwrap();
    let mut append = shard
        .append_frames_with_proof(b"A", std::iter::once(b"B".as_slice()))
        .unwrap();
    assert_eq!(append.operation_id_for_part(1), follower_id);
    assert!(
        append
            .try_join_frames(b"C", std::iter::once(b"D".as_slice()))
            .unwrap()
    );
    assert!(!append.try_join_frames(b"E", std::iter::empty()).unwrap());
    let published = append.publish(b"pair").unwrap();
    assert_eq!(published.sequence(), 1);
    assert_eq!(published.payload_bytes(), 4);
    drop(published);
    drop(shard);
    drop(store);

    let shard =
        Shard::open_with_frame_verifier(&path, reopen_pool(dir.path()), 0, verifier).unwrap();
    shard.state().unwrap().committed.tails[0] = crate::SEGMENT_BYTES - 4096;
    let mut append = shard
        .append_frames_with_proof(b"A", std::iter::once(&[0; 2048][..]))
        .unwrap();
    let before = append.payload_bytes();
    assert!(
        !append
            .try_join_frames(b"C", std::iter::once(&[0; 2048][..]))
            .unwrap()
    );
    assert_eq!(append.payload_bytes(), before);
}
