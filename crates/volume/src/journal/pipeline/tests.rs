use super::*;
use crate::{Limits, device::Group};
use std::os::unix::fs::FileExt;

fn fixture(root: &Path) -> Result<(Arc<Store>, PipelineShard)> {
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let pipeline = PipelineShard::create(&root.join("journal"), store.clone(), 7, SLOTS + 2)?;
    Ok((store, pipeline))
}

fn reopen(root: &Path) -> Result<(Arc<Store>, PipelineShard)> {
    let store = Arc::new(Store::new(
        Group::open(&[root.join("pool")])?,
        Limits::default(),
    )?);
    let journal = PipelineShard::open(&root.join("journal"), store.clone(), 7)?;
    Ok((store, journal))
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn compact_proofs_survive_loss_of_either_page() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let path = root.join("journal");
    let mut journal =
        PipelineShard::create_bounded(&path, store.clone(), 7, 9 * HEADER, true, |_| Ok(()))?;
    assert_eq!(&page_at(&journal.read.files.file, 0)?[..8], COMPACT_MAGIC);

    let body = [7; PAGE_BYTES];
    journal.stage(&body, b"unapproved")?;
    drop((journal, store));
    let (store, mut journal) = reopen(root)?;
    assert_eq!(journal.committed, 0);
    journal.stage(&body, b"first copy only")?;
    let staged = &journal.pending.as_ref().unwrap().body.record;
    let offset = journal.read.physical_offset(staged.offset) + journal.read.proof_offset();
    journal
        .read
        .files
        .file
        .write_all_at(&staged.encode_sized::<512>(), offset + proof::COMPACT_START)?;
    journal.read.files.file.sync_data()?;
    drop((journal, store));

    let (store, mut journal) = reopen(root)?;
    assert_eq!(journal.committed, 1);
    let approved = journal.publish_group([&body, &[8; PAGE_BYTES]], b"both copies")?;
    let proof =
        journal.read.physical_offset(approved.extent().offset) + journal.read.proof_offset();
    let a = page_at(&journal.read.files.file, proof)?;
    let b = page_at(&journal.read.files.file, proof + HEADER)?;
    assert_eq!(&a[PAGE_BYTES - 512..], &b[..512]);
    assert!(
        a[..PAGE_BYTES - 512]
            .iter()
            .chain(&b[512..])
            .all(|byte| *byte == 0)
    );
    journal
        .read
        .files
        .file
        .write_all_at(&[0xFD; PAGE_BYTES], proof)?;
    journal.read.files.file.sync_data()?;
    drop((journal, store));

    let (store, journal) = reopen(root)?;
    assert_eq!(journal.committed, 2);
    journal.read.files.file.write_all_at(&a, proof)?;
    journal
        .read
        .files
        .file
        .write_all_at(&[0xFD; PAGE_BYTES], proof + HEADER)?;
    journal.read.files.file.sync_data()?;
    drop((journal, store));

    let (_, journal) = reopen(root)?;
    let recovered = journal.read_record(2)?.unwrap();
    assert_eq!(recovered.mutation(), b"both copies");
    let mut output = [0; PAGE_BYTES];
    journal.read.files.file.read_exact_at(
        &mut output,
        journal.read.physical_offset(recovered.offset) + HEADER,
    )?;
    assert_eq!(output, [8; PAGE_BYTES]);
    journal
        .read
        .files
        .file
        .write_all_at(&[0xFD; PAGE_BYTES], proof)?;
    journal.read.files.file.sync_data()?;
    drop(journal);
    assert!(matches!(reopen(root), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn adjacent_approval_reads_respect_transfer_limit_and_short_file() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_, mut journal) = fixture(temp.path())?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    let approved = journal.finish()?;
    for (transfer, operations) in [(2 * PAGE_BYTES, 1), (PAGE_BYTES, 2)] {
        Arc::get_mut(&mut journal.read.files)
            .unwrap()
            .file
            .isolate_queue_for_test(transfer)?;
        let record = journal.read_record(approved.sequence())?.unwrap();
        assert_eq!(record.mutation(), b"key");
        assert_eq!(record.extent(), approved.extent());
        let stats = journal.read.files.file.queue_stats().unwrap();
        let reads = stats.by_op[crate::device::IoOp::Read as usize];
        assert_eq!(reads.operations, operations);
        assert_eq!(reads.completed_bytes, 2 * HEADER);
    }
    journal
        .read
        .files
        .file
        .set_len(approved.extent().offset + 2 * HEADER + 1)?;
    assert!(matches!(
        journal.read_record(approved.sequence()),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
    ));
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn grouped_approval_recovers_both_bodies_or_fails_closed() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let mut journal = PipelineShard::create_grouped(&root.join("journal"), store.clone(), 7, 2)?;
    let first = [5; PAGE_BYTES];
    let second = [9; PAGE_BYTES];
    journal.stage_parts(&[&first, &second], b"group")?;
    drop((journal, store));

    let (store, mut journal) = reopen(root)?;
    assert_eq!(journal.pending_approvals(), 0);
    let record = journal.publish_group([&first, &second], b"group")?;
    let extent = record.extent();
    let mut different = journal.read_record(record.sequence())?.unwrap();
    different.mutation[0] ^= 1;
    assert_eq!(record.sequence(), 1);
    assert_eq!(store.activity().journal_appends, 0);
    drop((record, journal, store));

    let file = OpenOptions::new()
        .write(true)
        .open(root.join("journal/pipeline"))?;
    file.write_all_at(&different.encode(), extent.offset + 2 * HEADER)?;
    file.sync_data()?;
    assert!(matches!(
        reopen(root),
        Err(Error::Corruption(message)) if message == "conflicting journal approval copies"
    ));
    file.write_all_at(b"torn", extent.offset + 2 * HEADER)?;
    file.sync_data()?;
    let (store, journal) = reopen(root)?;
    assert_eq!(journal.pending_approvals(), 1);
    drop((journal, store));
    file.write_all_at(b"torn", extent.offset + HEADER)?;
    file.sync_data()?;
    assert!(matches!(reopen(root), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn interrupted_combined_write_recovers_the_approved_prefix() -> Result<()> {
    for a in 0..3 {
        for b in 0..3 {
            for lookahead_written in [false, true] {
                let directory = tempfile::tempdir()?;
                let root = directory.path();
                let (store, mut journal) = fixture(root)?;
                journal.stage(&[7; PAGE_BYTES], b"old")?;
                let first = journal.advance(&[8; PAGE_BYTES], b"next")?.extent();
                let second = &journal.pending.as_ref().unwrap().body.record;
                let proof = second.encode();
                let cut = second.cut;
                drop((journal, store));
                let file = OpenOptions::new()
                    .write(true)
                    .open(root.join("journal/pipeline"))?;
                let torn = [0xff; PAGE_BYTES];
                for (state, offset) in [(a, cut.tails[0] - 2 * HEADER), (b, cut.tails[0] - HEADER)]
                {
                    match state {
                        1 => file.write_all_at(&proof, offset)?,
                        2 => file.write_all_at(&torn, offset)?,
                        _ => {}
                    }
                }
                if lookahead_written {
                    file.write_all_at(&[9; PAGE_BYTES], cut.tails[0])?;
                }
                file.sync_data()?;
                drop(file);
                let reopened = reopen(root);
                if a == 2 && b == 2 {
                    assert!(matches!(reopened, Err(Error::Corruption(_))));
                    continue;
                }
                let (store, mut journal) = reopened?;
                let second_approved = a == 1 || b == 1;
                assert_eq!(journal.pending_approvals(), 1 + u64::from(second_approved));
                let mut data = [0; PAGE_BYTES];
                journal.read_payload(first, &mut data)?;
                assert_eq!(data, [7; PAGE_BYTES]);
                journal.visit_pending(|record| {
                    let expected = if record.sequence() == 1 { 7 } else { 8 };
                    journal.read_payload(record.extent(), &mut data)?;
                    assert_eq!(data, [expected; PAGE_BYTES]);
                    Ok(())
                })?;
                journal.stage(&[4; PAGE_BYTES], b"overwrite orphan")?;
                let record = journal.finish()?;
                assert_eq!(record.sequence(), 2 + u64::from(second_approved));
                drop((record, journal, store));
                let (_store, journal) = reopen(root)?;
                assert_eq!(journal.pending_approvals(), 2 + u64::from(second_approved));
            }
        }
    }
    Ok(())
}

#[test]
fn checkpoint_and_cancel_keep_the_unapproved_body_invisible() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (store, mut journal) = fixture(root)?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    journal.advance(&[8; PAGE_BYTES], b"key")?;
    assert_eq!(store.activity().journal_appends, 1);
    assert_eq!(
        journal.checkpoint(2, |tx, record| {
            tx.put(record.mutation(), &record.extent().encode())
        })?,
        1
    );
    journal.cancel();
    assert_eq!(store.activity().journal_appends, 0);
    drop((journal, store));

    let (store, journal) = reopen(root)?;
    assert_eq!(journal.pending_approvals(), 0);
    let extent = Extent::decode(store.get(b"key")?.unwrap().as_ref())?;
    let mut data = [0; PAGE_BYTES];
    journal.read_payload(extent, &mut data)?;
    assert_eq!(data, [7; PAGE_BYTES]);
    Ok(())
}

#[test]
fn surviving_approval_for_a_damaged_payload_fails_closed() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (store, mut journal) = fixture(root)?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    let extent = journal.finish()?.extent();
    drop((journal, store));
    let file = OpenOptions::new()
        .write(true)
        .open(root.join("journal/pipeline"))?;
    file.write_all_at(b"bad", extent.offset)?;
    file.write_all_at(b"bad", extent.offset + HEADER)?;
    file.sync_data()?;
    assert!(matches!(reopen(root), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn full_window_can_finish_without_admitting_an_extra_body() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let (store, mut journal) = fixture(directory.path())?;
    let data = [5; PAGE_BYTES];
    journal.stage(&data, b"key")?;
    for sequence in 1..SLOTS {
        assert_eq!(journal.advance(&data, b"key")?.sequence(), sequence);
    }
    assert!(matches!(
        journal.advance(&data, b"extra"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(store.activity().journal_appends, 1);
    assert_eq!(journal.finish()?.sequence(), SLOTS);
    assert_eq!(store.activity().journal_appends, 0);
    assert_eq!(journal.pending_approvals(), SLOTS);
    Ok(())
}

#[test]
fn advance_keeps_one_append_slot_when_another_journal_is_active() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let (store, mut journal) = fixture(directory.path())?;
    let other = store.admit(Kind::Journal)?;
    journal.stage(&[7; PAGE_BYTES], b"first")?;
    assert_eq!(store.activity().journal_appends, 2);
    assert!(matches!(
        store.admit(Kind::Journal),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(journal.advance(&[8; PAGE_BYTES], b"second")?.sequence(), 1);
    assert_eq!(store.activity().journal_appends, 2);
    assert_eq!(journal.finish()?.sequence(), 2);
    assert_eq!(store.activity().journal_appends, 1);
    journal.stage(&[9; PAGE_BYTES], b"cancel")?;
    journal.cancel();
    assert_eq!(store.activity().journal_appends, 1);
    drop(other);
    assert_eq!(store.activity().journal_appends, 0);

    journal.stage(&[10; PAGE_BYTES], b"draining-first")?;
    assert!(matches!(
        store.drain(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        journal.advance(&[11; PAGE_BYTES], b"draining-second"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(journal.finish()?.sequence(), 3);
    store.drain(Duration::ZERO)?;
    Ok(())
}

#[test]
fn failed_combined_write_fences_without_holding_append_permits() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (store, mut journal) = fixture(root)?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    let first = journal.advance(&[8; PAGE_BYTES], b"unapproved")?.extent();
    Arc::get_mut(&mut journal.read.files).unwrap().file =
        IoFile::new(File::open(root.join("journal/pipeline"))?);
    assert!(matches!(
        journal.advance(&[9; PAGE_BYTES], b"not attempted twice"),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(store.activity().journal_appends, 0);
    assert!(matches!(journal.finish(), Err(Error::OutcomeUnknown(_))));
    drop((journal, store));

    let (_store, journal) = reopen(root)?;
    assert_eq!(journal.pending_approvals(), 1);
    let mut data = [0; PAGE_BYTES];
    journal.read_payload(first, &mut data)?;
    assert_eq!(data, [7; PAGE_BYTES]);
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn reused_slot_ignores_an_old_copy_without_exposing_the_retired_extent() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let mut journal = PipelineShard::create(&root.join("journal"), store.clone(), 7, 2)?;
    journal.stage(&[7; PAGE_BYTES], b"a")?;
    let retired = journal.finish()?.extent();
    journal.stage(&[8; PAGE_BYTES], b"b")?;
    journal.finish()?;
    journal.checkpoint(2, |tx, record| {
        let bytes = [if record.sequence() == 1 { 7 } else { 8 }; PAGE_BYTES];
        tx.put(record.mutation(), &bytes)
    })?;
    journal.authorize_reuse_through(2)?;
    // Even equal old and new payloads cannot make a retired extent readable.
    journal.stage(&[7; PAGE_BYTES], b"new")?;
    let record = &journal.pending.as_ref().unwrap().body.record;
    let new = record.extent();
    assert_ne!(new.offset, retired.offset);
    let proof = record.encode();
    let at = journal.read.physical_offset(record.offset);
    drop((journal, store));
    let file = OpenOptions::new()
        .write(true)
        .open(root.join("journal/pipeline"))?;
    file.write_all_at(&proof, at + HEADER)?;
    file.sync_data()?;
    drop(file);

    let (store, journal) = reopen(root)?;
    assert_eq!(journal.reuse_count(), 1);
    assert_eq!(journal.pending_approvals(), 1);
    let mut data = [0; PAGE_BYTES];
    assert!(journal.read_payload(retired, &mut data).is_err());
    journal.read_payload(new, &mut data)?;
    assert_eq!(data, [7; PAGE_BYTES]);
    assert_eq!(store.get(b"a")?.unwrap().as_ref(), &[7; PAGE_BYTES]);
    assert_eq!(store.get(b"b")?.unwrap().as_ref(), &[8; PAGE_BYTES]);
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn partial_reuse_preserves_pending_proofs_and_declines_noncontiguous_advance() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let mut journal = PipelineShard::create(&root.join("journal"), store.clone(), 7, 2)?;
    journal.stage(&[1; PAGE_BYTES], b"first")?;
    let first = journal.finish()?.extent();
    assert!(matches!(
        journal.authorize_reuse_through(1),
        Err(Error::Conflict(_))
    ));
    journal.stage(&[2; PAGE_BYTES], b"second")?;
    let second = journal.finish()?.extent();
    journal.checkpoint(1, |tx, record| tx.put(record.mutation(), &[1; PAGE_BYTES]))?;
    assert_eq!(journal.retained_record(1)?.extent(), first);
    assert_eq!(journal.payload_sequence(second)?, 2);
    assert!(matches!(
        journal.retained_record(2),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        journal.authorize_reuse_through(2),
        Err(Error::Conflict(_))
    ));
    journal.authorize_reuse_through(1)?;
    assert_eq!(journal.reuse_count(), 1);
    assert!(journal.payload_sequence(first).is_err());
    journal.stage(&[3; PAGE_BYTES], b"not approved")?;
    drop((journal, store));

    let (store, mut journal) = reopen(root)?;
    assert_eq!(journal.reuse_cut(), 1);
    assert_eq!(journal.pending_approvals(), 1);
    let mut output = [0; PAGE_BYTES];
    journal.read_payload(second, &mut output)?;
    assert_eq!(output, [2; PAGE_BYTES]);
    assert_eq!(store.get(b"first")?.unwrap().as_ref(), &[1; PAGE_BYTES]);
    journal.stage(&[3; PAGE_BYTES], b"third")?;
    let third = journal.finish()?.extent();
    journal.checkpoint(2, |tx, record| {
        tx.put(record.mutation(), &[record.sequence() as u8; PAGE_BYTES])
    })?;
    assert_eq!(journal.retained_record(2)?.extent(), second);
    assert_eq!(journal.retained_record(3)?.extent(), third);
    journal.authorize_reuse_through(3)?;
    assert!(journal.can_stage(1)?);
    assert!(!journal.can_stage(2)?);
    journal.stage(&[4; PAGE_BYTES], b"fourth")?;
    assert!(matches!(
        journal.advance(&[5; PAGE_BYTES], b"fifth"),
        Err(Error::ResourceExhausted(_))
    ));
    let fourth = journal.finish()?.extent();
    journal.stage(&[5; PAGE_BYTES], b"fifth")?;
    let fifth = journal.finish()?.extent();
    assert_eq!(
        journal.read.files.file.metadata()?.len(),
        journal.read.identity.capacity
    );
    assert_eq!(&page_at(&journal.read.files.file, 0)?[..8], MAGIC);
    drop((journal, store));

    let (_store, journal) = reopen(root)?;
    assert_eq!(journal.reuse_cut(), 3);
    assert_eq!(journal.pending_approvals(), 2);
    for (extent, byte) in [(fourth, 4), (fifth, 5)] {
        journal.read_payload(extent, &mut output)?;
        assert_eq!(output, [byte; PAGE_BYTES]);
    }
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn partial_reuse_recovers_the_certified_slot_boundary_after_a_commit_error() -> Result<()> {
    use crate::{
        device::{FaultAction, FaultInjection},
        tree::Mutation,
    };

    fn inject(store: &Store, event: usize) -> Result<()> {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()
    }

    fn materialize_and_reuse(journal: &mut PipelineShard) -> Result<()> {
        journal.authorize_reuse_with(1, |store, key, marker, check| {
            let mutations = [
                Mutation {
                    key: b"first",
                    value: Some(&[1; PAGE_BYTES]),
                },
                Mutation {
                    key,
                    value: Some(marker),
                },
            ];
            store
                .begin_write_wait(Duration::from_secs(2))?
                .commit_sorted_with_check(&mutations, |read| check.validate(read))?;
            Ok(())
        })
    }

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let path = root.join("pool");
    let seed = root.join("seed");
    let store = Arc::new(Store::new(
        Group::create_image(&path, 64 << 20)?,
        Limits::default(),
    )?);
    let mut journal = PipelineShard::create(&root.join("journal"), store.clone(), 7, 2)?;
    journal.stage(&[1; PAGE_BYTES], b"first")?;
    let first = journal.finish()?.extent();
    journal.stage(&[2; PAGE_BYTES], b"second")?;
    let second = journal.finish()?.extent();
    journal.checkpoint(1, |tx, record| {
        tx.put(record.mutation(), &record.extent().encode())
    })?;
    assert!(matches!(
        journal.authorize_reuse_with(1, |_, _, _, check| check.validate(|_| Ok(None))),
        Err(Error::Corruption(_))
    ));
    assert_eq!(journal.reuse_cut(), 0);
    assert!(!journal.can_stage(1)?);
    drop((journal, store));
    std::fs::copy(&path, &seed)?;

    let (store, mut journal) = reopen(root)?;
    let count = || {
        let io = store.telemetry().commit.io;
        (io.write_calls + io.flush_calls) as usize
    };
    inject(&store, usize::MAX)?;
    let before = count();
    let generation = store.generation()?;
    materialize_and_reuse(&mut journal)?;
    assert_eq!(store.generation()?, generation + 1);
    let events = count() - before;
    assert!(events > 4);
    drop((journal, store));

    for (event, durable) in [(1, false), (events - 1, true)] {
        std::fs::copy(&seed, &path)?;
        let (store, mut journal) = reopen(root)?;
        inject(&store, event)?;
        let result = materialize_and_reuse(&mut journal);
        assert!(result.is_err());
        if durable {
            assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
        }
        assert_eq!(journal.reuse_cut(), 0);
        assert!(journal.stage(&[3; PAGE_BYTES], b"blocked").is_err());
        drop((journal, store));

        let (store, mut journal) = reopen(root)?;
        assert_eq!(journal.reuse_cut(), u64::from(durable));
        assert_eq!(journal.pending_approvals(), 1);
        let saved = store.get(b"first")?.unwrap();
        let mut output = [0; PAGE_BYTES];
        journal.read_payload(second, &mut output)?;
        assert_eq!(output, [2; PAGE_BYTES]);
        if durable {
            assert_eq!(saved.as_ref(), &[1; PAGE_BYTES]);
            assert!(journal.read_payload(first, &mut output).is_err());
            journal.stage(&[3; PAGE_BYTES], b"third")?;
            assert_eq!(journal.finish()?.sequence(), 3);
        } else {
            assert_eq!(Extent::decode(&saved)?, first);
            journal.read_payload(first, &mut output)?;
            assert_eq!(output, [1; PAGE_BYTES]);
            assert!(!journal.can_stage(1)?);
        }
        assert_eq!(
            journal.read.files.file.metadata()?.len(),
            journal.read.identity.capacity
        );
    }
    Ok(())
}

#[test]
fn failed_checkpoint_recovers_approved_data_from_the_surviving_cut() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (store, mut journal) = fixture(root)?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    let extent = journal.advance(&[8; PAGE_BYTES], b"later")?.extent();
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
    }
    assert!(
        journal
            .checkpoint(1, |tx, record| {
                tx.put(record.mutation(), &record.extent().encode())
            })
            .is_err()
    );
    assert_eq!(store.activity().journal_appends, 0);
    drop((journal, store));

    let (store, journal) = reopen(root)?;
    let mut chosen = store
        .get(b"key")?
        .map(|raw| Extent::decode(&raw))
        .transpose()?;
    journal.visit_pending(|record| {
        assert_eq!(record.mutation(), b"key");
        chosen = Some(record.extent());
        Ok(())
    })?;
    assert_eq!(chosen, Some(extent));
    let mut data = [0; PAGE_BYTES];
    journal.read_payload(extent, &mut data)?;
    assert_eq!(data, [7; PAGE_BYTES]);
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn sorted_checkpoint_distinguishes_a_stale_cut_from_uncertain_publication() -> Result<()> {
    use crate::{
        device::{FaultAction, FaultInjection},
        tree::Mutation,
    };

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let image = root.join("pool");
    let seed = root.join("seed");
    let (store, mut journal) = fixture(root)?;
    journal.stage(&[7; PAGE_BYTES], b"key")?;
    let extent = journal.finish()?.extent();
    let encoded = extent.encode();
    let checkpoint = |journal: &mut PipelineShard| {
        journal.checkpoint_sorted(
            [Mutation {
                key: b"\x81key",
                value: Some(&encoded),
            }]
            .into_iter(),
        )
    };
    drop((journal, store));
    std::fs::copy(&image, &seed)?;
    let restore = || {
        std::fs::copy(&seed, &image)?;
        reopen(root)
    };

    let (store, mut journal) = restore()?;
    store.transaction(|tx| {
        journal
            .read
            .identity
            .put_cursor(tx, journal.read.cursor(1)?)
    })?;
    assert!(matches!(
        checkpoint(&mut journal),
        Err(Error::Corruption(message)) if message == "durable pipeline checkpoint and local cut disagree"
    ));
    journal.healthy()?;
    assert!(store.get(b"\x81key")?.is_none());
    assert_eq!(journal.pending_approvals(), 1);
    drop((journal, store));

    let inject = |store: &Store, fault: FaultInjection| {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(fault))?;
        tx.abort()
    };
    let (store, mut journal) = restore()?;
    inject(
        &store,
        FaultInjection {
            event: usize::MAX,
            action: FaultAction::FailBefore,
        },
    )?;
    let before = store.telemetry().commit.io;
    assert_eq!(checkpoint(&mut journal)?, 1);
    let after = store.telemetry().commit.io;
    let last =
        (after.write_calls + after.flush_calls - before.write_calls - before.flush_calls) as usize;
    drop((journal, store));

    let verify_reopen = |committed: bool| -> Result<()> {
        let (store, journal) = reopen(root)?;
        assert_eq!(journal.pending_approvals(), u64::from(!committed));
        assert_eq!(
            store.get(b"\x81key")?.as_deref(),
            committed.then_some(encoded.as_slice())
        );
        let mut data = [0; PAGE_BYTES];
        journal.read_payload(extent, &mut data)?;
        assert_eq!(data, [7; PAGE_BYTES]);
        Ok(())
    };
    for (event, action, committed) in [
        (1, FaultAction::FailBefore, false),
        (last, FaultAction::FailAfter, true),
    ] {
        let fault = FaultInjection { event, action };
        let (store, mut journal) = restore()?;
        inject(&store, fault)?;
        let expected = journal
            .checkpoint(1, |tx, _| tx.put(b"\x81key", &encoded))
            .unwrap_err();
        assert!(journal.healthy().is_err());
        drop((journal, store));
        verify_reopen(committed)?;

        let (store, mut journal) = restore()?;
        inject(&store, fault)?;
        let error = checkpoint(&mut journal).unwrap_err();
        // A failed early write can also surface OutcomeUnknown when rollback sees a fence.
        // The returned error follows the overlay path, independently of the recovered cut.
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected)
        );
        assert!(journal.healthy().is_err());
        drop((journal, store));
        verify_reopen(committed)?;
    }
    Ok(())
}
