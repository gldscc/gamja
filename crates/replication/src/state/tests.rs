use super::{codec::*, *};
use crate::test_support::{grp_id, rep_id};
use contracts::slab::SlabId;
use model::binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame};
use std::sync::Arc;

#[test]
fn ensure_meta_initializes_verifies_and_advances_term() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "ensure-meta.img",
        32 << 20,
        volume::Limits::default(),
    )?;
    let state = ReplState::new(store);
    let group = grp_id(1);
    let replica = rep_id(1);
    let initial_term = AuthorityTerm(2);
    let next_term = AuthorityTerm(3);

    assert_eq!(state.load_meta()?, None);
    let initial = ReplMeta {
        version: ReplMeta::VERSION,
        group,
        replica,
        current_term: initial_term,
        committed_order: 0,
        committed_term: AuthorityTerm::ZERO,
        voted_for: None,
    };
    assert_eq!(state.ensure_meta(group, replica, initial_term)?, initial);
    assert_eq!(state.load_meta()?, Some(initial));

    let (voted, granted) = state.cast_vote(initial_term, replica, true)?;
    assert!(granted);
    assert_eq!(voted.voted_for, Some(replica));
    assert_eq!(state.ensure_meta(group, replica, initial_term)?, voted);
    assert_eq!(state.ensure_meta(group, replica, AuthorityTerm(1))?, voted);
    for (wrong_group, wrong_replica) in [(grp_id(2), replica), (group, rep_id(2))] {
        assert!(matches!(
            state.ensure_meta(wrong_group, wrong_replica, next_term),
            Err(Error::Conflict(_))
        ));
    }
    assert_eq!(state.load_meta()?, Some(voted));

    let advanced = ReplMeta {
        current_term: next_term,
        ..initial
    };
    assert_eq!(state.ensure_meta(group, replica, next_term)?, advanced);
    assert_eq!(state.load_meta()?, Some(advanced));
    Ok(())
}

fn reseal_with_patch(frame: &[u8], magic: &[u8], off: usize, patch: &[u8]) -> Vec<u8> {
    let mut body = frame[magic.len()..frame.len() - BLAKE3_TRAILER_LEN].to_vec();
    let rel = off - magic.len();
    body[rel..rel + patch.len()].copy_from_slice(patch);
    seal_blake3_frame(magic, &body)
}

#[test]
fn binary_pending_shard_delete_roundtrips_and_rejects_corrupt_or_json() -> Result<()> {
    for reason in [
        OrphanReason::HealerRelocated,
        OrphanReason::StripeRetired,
        OrphanReason::ManifestSuperseded,
        OrphanReason::ReverseScrub,
    ] {
        let record = StoredPendingShardDelete {
            entry: PendingShardDelete {
                slab_id: SlabId(42),
                shard_index: 2,
                target_replica: rep_id(5),
                enqueued_at_ms: 1_000,
                grace_until_ms: 61_000,
                reason,
            },
            shard_bytes: 65_536,
        };
        model::binary::assert_sealed_codec_contract(
            &record,
            model::binary::Magic::ReplicationPendingDelete,
            |r| encode_pending_delete(r).map(|buf| buf.to_vec()),
            decode_pending_delete,
        );
        let encoded = encode_pending_delete(&record)?;
        assert_eq!(encoded.len(), PENDING_DELETE_BINARY_BYTES);
    }

    let sample_entry = PendingShardDelete {
        slab_id: SlabId(42),
        shard_index: 2,
        target_replica: rep_id(5),
        enqueued_at_ms: 1_000,
        grace_until_ms: 61_000,
        reason: OrphanReason::HealerRelocated,
    };
    let sample = encode_pending_delete(&StoredPendingShardDelete {
        entry: sample_entry,
        shard_bytes: 1024,
    })?;
    let legacy_json = serde_json::to_vec(&sample_entry).unwrap();
    assert!(matches!(
        decode_pending_delete(&legacy_json),
        Err(Error::Corruption(_))
    ));

    for (off, bytes) in [(4usize, &3u16.to_le_bytes()[..]), (47, &[9][..])] {
        let mut raw_bad = sample;
        raw_bad[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(matches!(
            decode_pending_delete(&raw_bad),
            Err(Error::Corruption(_))
        ));

        let resealed = reseal_with_patch(&sample, PENDING_DELETE_CODEC_MAGIC, off, bytes);
        assert!(matches!(
            decode_pending_delete(&resealed),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

#[test]
fn pending_delete_tail_capture_visits_bounded_rows_on_large_backlog() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "tail-bound.img",
        32 << 20,
        volume::Limits::default(),
    )?;
    let state = ReplState::new(store.clone());

    // Seed neighbor keys strictly before and at/after the pending-delete prefix to verify
    // `PENDING_SHARD_DELETE_PREFIX_END` isolates the prefix cleanly during reverse seek.
    store.transaction_wait(std::time::Duration::from_secs(2), |tx| {
        tx.put(b"\x80repl/pending-shard-delete/v0/before", b"before")?;
        tx.put(PENDING_SHARD_DELETE_PREFIX_END, b"exact-end")?;
        tx.put(b"\x80repl/pending-shard-delete/v2/after", b"after")?;
        Ok(())
    })?;

    // Empty pending-delete queue with neighbor keys returns no tail and visits at most 1 row.
    let empty_page =
        state.list_shard_deletes_page(None, None, MAX_PENDING_DELETE_SCAN_LIMIT, true)?;
    assert!(empty_page.entries.is_empty());
    assert_eq!(empty_page.pass_tail, None);
    assert!(empty_page.reached_pass_end);
    assert!(empty_page.rows_visited <= 1);

    // Enqueue a backlog larger than `MAX_PENDING_DELETE_SCAN_LIMIT` (4096 + 1000 = 5096 rows).
    let backlog_len = MAX_PENDING_DELETE_SCAN_LIMIT + 1000;
    let batch: Vec<(PendingShardDelete, u64)> = (1..=backlog_len as u64)
        .map(|slab| {
            (
                PendingShardDelete {
                    slab_id: SlabId(slab),
                    shard_index: 0,
                    target_replica: rep_id(1),
                    enqueued_at_ms: 100,
                    grace_until_ms: 200,
                    reason: OrphanReason::StripeRetired,
                },
                4096,
            )
        })
        .collect();
    // Insert in chunks to stay well under per-transaction limits.
    for chunk in batch.chunks(64) {
        state.enqueue_shard_deletes(chunk)?;
    }
    let expected_tail = PendingShardDeleteKey {
        slab_id: SlabId(backlog_len as u64),
        shard_index: 0,
        target_replica: rep_id(1),
    };

    // Full-limit pass start: must visit at most `MAX_PENDING_DELETE_SCAN_LIMIT + 1` rows
    // (the bounded page + 1 O(log N) reverse seek), never all 5096 backlog rows.
    let full_page =
        state.list_shard_deletes_page(None, None, MAX_PENDING_DELETE_SCAN_LIMIT, true)?;
    assert_eq!(full_page.entries.len(), MAX_PENDING_DELETE_SCAN_LIMIT);
    assert_eq!(full_page.pass_tail, Some(expected_tail));
    assert!(!full_page.reached_pass_end);
    assert_eq!(
        full_page.rows_visited,
        MAX_PENDING_DELETE_SCAN_LIMIT + 1,
        "tail capture must visit O(1) extra row instead of scanning remaining backlog"
    );

    // Small-limit pass start on the same 5096-row backlog: must visit exactly `limit + 1` rows.
    let small_page = state.list_shard_deletes_page(None, None, 8, true)?;
    assert_eq!(small_page.entries.len(), 8);
    assert_eq!(small_page.pass_tail, Some(expected_tail));
    assert!(!small_page.reached_pass_end);
    assert_eq!(small_page.rows_visited, 9);

    // Continuation page reaching the exact captured tail marks `reached_pass_end = true`
    // with bounded row visits (`1000` remaining entries + 1 boundary row ending the prefix).
    let last_of_first_page = PendingShardDeleteKey::from(full_page.entries.last().unwrap().0);
    let second_page = state.list_shard_deletes_page(
        Some(last_of_first_page),
        full_page.pass_tail,
        MAX_PENDING_DELETE_SCAN_LIMIT,
        false,
    )?;
    assert_eq!(second_page.entries.len(), 1000);
    assert_eq!(second_page.pass_tail, Some(expected_tail));
    assert!(second_page.reached_pass_end);
    assert_eq!(second_page.rows_visited, 1001);

    Ok(())
}

fn run_barrier_concurrent_enqueue_race(
    state_a: &ReplState,
    state_b: &ReplState,
    entry_a: PendingShardDelete,
    bytes_a: u64,
    entry_b: PendingShardDelete,
    bytes_b: u64,
) -> Result<usize> {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    let both_snapshotted = Arc::new(Barrier::new(2));
    let first_committed = Arc::new(Barrier::new(2));
    let b_attempts = Arc::new(AtomicUsize::new(0));

    let (res_a, res_b) = std::thread::scope(|scope| {
        let snap_a = Arc::clone(&both_snapshotted);
        let done_a = Arc::clone(&first_committed);
        let handle_a = scope.spawn(move || {
            let res = state_a.enqueue_shard_deletes_with_hook(&[(entry_a, bytes_a)], |attempt| {
                if attempt == 0 {
                    snap_a.wait();
                }
            });
            done_a.wait();
            res
        });

        let snap_b = Arc::clone(&both_snapshotted);
        let done_b = Arc::clone(&first_committed);
        let attempts_b = Arc::clone(&b_attempts);
        let handle_b = scope.spawn(move || {
            state_b.enqueue_shard_deletes_with_hook(&[(entry_b, bytes_b)], |attempt| {
                attempts_b.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    snap_b.wait();
                    done_b.wait();
                }
            })
        });

        (handle_a.join().unwrap(), handle_b.join().unwrap())
    });

    assert_eq!(res_a?, 1);
    assert_eq!(res_b?, 1);
    Ok(b_attempts.load(Ordering::SeqCst))
}

#[test]
fn concurrent_local_pending_delete_enqueues_merge_atomically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "concurrent-local-enqueue.img",
        32 << 20,
        volume::Limits::default(),
    )?;
    // Two independent ReplState handles backed by the same Store.
    let state_a = ReplState::new(Arc::clone(&store));
    let state_b = ReplState::new(Arc::clone(&store));
    let target = rep_id(3);

    // Phase 1: Concurrent insert race (AssertAbsent CAS conflict).
    // Thread A has longer grace_until_ms + earlier enqueued_at_ms; Thread B has larger shard_bytes.
    let insert_a = PendingShardDelete {
        slab_id: SlabId(77),
        shard_index: 1,
        target_replica: target,
        enqueued_at_ms: 1_000,
        grace_until_ms: 90_000,
        reason: OrphanReason::HealerRelocated,
    };
    let insert_b = PendingShardDelete {
        slab_id: SlabId(77),
        shard_index: 1,
        target_replica: target,
        enqueued_at_ms: 2_000,
        grace_until_ms: 30_000,
        reason: OrphanReason::StripeRetired,
    };
    let attempts_phase1 =
        run_barrier_concurrent_enqueue_race(&state_a, &state_b, insert_a, 4_096, insert_b, 65_536)?;
    assert!(
        attempts_phase1 >= 2,
        "stale concurrent insert must observe CAS failure and retry"
    );
    let page1 = state_a.list_shard_deletes_page(None, None, 8, false)?;
    assert_eq!(page1.entries.len(), 1);
    assert_eq!(page1.entries[0].0.grace_until_ms, 90_000);
    assert_eq!(page1.entries[0].0.enqueued_at_ms, 1_000);
    assert_eq!(page1.entries[0].1, 65_536);

    // Phase 2: Concurrent update race on the existing entry (AssertEq CAS conflict).
    // Thread A extends grace_until_ms; Thread B lowers enqueued_at_ms and raises shard_bytes.
    let update_a = PendingShardDelete {
        enqueued_at_ms: 1_500,
        grace_until_ms: 200_000,
        ..insert_a
    };
    let update_b = PendingShardDelete {
        enqueued_at_ms: 500,
        grace_until_ms: 120_000,
        ..insert_b
    };
    let attempts_phase2 = run_barrier_concurrent_enqueue_race(
        &state_a, &state_b, update_a, 16_384, update_b, 131_072,
    )?;
    assert!(
        attempts_phase2 >= 2,
        "stale concurrent update must observe CAS failure and retry"
    );
    let page2 = state_b.list_shard_deletes_page(None, None, 8, false)?;
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].0.grace_until_ms, 200_000);
    assert_eq!(page2.entries[0].0.enqueued_at_ms, 500);
    assert_eq!(page2.entries[0].1, 131_072);

    Ok(())
}

#[test]
fn dropped_weak_durability_port_fails_closed_without_noop_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "dropped-weak-durability.img",
        32 << 20,
        volume::Limits::default(),
    )?;
    let port: Arc<dyn contracts::storage::KvDurabilityPort> =
        Arc::new(contracts::storage::NoopKvDurabilityPort);
    let state = ReplState::with_durability(Arc::clone(&store), Arc::downgrade(&port));
    drop(port);

    let entry = PendingShardDelete {
        slab_id: SlabId(77),
        shard_index: 0,
        target_replica: rep_id(9),
        enqueued_at_ms: 1_000,
        grace_until_ms: 61_000,
        reason: OrphanReason::StripeRetired,
    };
    let enqueue_err = state.enqueue_shard_deletes(&[(entry, 4_096)]).unwrap_err();
    assert!(
        matches!(enqueue_err, model::Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown when durability owner is dropped, got {enqueue_err:?}"
    );
    let remove_err = state
        .remove_pending_shard_delete(entry.slab_id, entry.shard_index, entry.target_replica)
        .unwrap_err();
    assert!(
        matches!(remove_err, model::Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown on remove when durability owner is dropped, got {remove_err:?}"
    );
    assert_eq!(state.count_pending_shard_deletes()?, 0);
    Ok(())
}
