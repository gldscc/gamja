use super::{codec::*, *};
use crate::test_support::rep_id;
use contracts::slab::SlabId;
use model::binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame};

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
