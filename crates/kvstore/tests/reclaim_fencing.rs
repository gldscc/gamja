//! Deterministic two-session regression tests verifying retired-row cleanup fencing
//! against concurrent collection recreation and generation reuse (PR #719 round-2 finding).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::TableId;
use kvstore::engine::schema;
use kvstore::resp::RespValue;
use kvstore::{KvEngine, SessionState};
use model::time::Clock;

fn make_engine(initial_ms: u64) -> (Arc<KvEngine>, Arc<InMemoryTablePort>, Arc<MockClock>) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(initial_ms));
    let engine = Arc::new(KvEngine::new(
        TableId(99),
        table.clone(),
        clock.clone(),
        None,
    ));
    (engine, table, clock)
}

/// Pausing `DEL` cleanup right after tombstone publication while a second session recreates
/// the collection must never delete rows belonging to the newly recreated generation.
#[test]
fn del_cleanup_paused_after_tombstone_preserves_concurrent_recreation() {
    let (engine, table, _clock) = make_engine(10_000);
    let mut sess1 = SessionState::new(1, "ns", "cl", false);
    let ks = sess1.keyspace();

    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h", "old_f", "old_v"]),
        RespValue::integer(1)
    );

    // Pause DEL's inline cleanup right before its `query_pk` (immediately after DEL commits
    // its tombstone) and let Session 2 recreate the hash at generation 2.
    let interleaved = Arc::new(AtomicBool::new(false));
    let interleaved_cb = interleaved.clone();
    let engine_cb = engine.clone();
    table.set_before_query_hook(Box::new(move || {
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["HSET", "h", "fresh1", "v1"]),
            RespValue::integer(1)
        );
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["HSET", "h", "fresh2", "v2"]),
            RespValue::integer(1)
        );
        interleaved_cb.store(true, Ordering::SeqCst);
    }));

    assert_eq!(
        exec(&engine, &mut sess1, &["DEL", "h"]),
        RespValue::integer(1)
    );
    assert!(
        interleaved.load(Ordering::SeqCst),
        "recreation hook must have interleaved between tombstone commit and cleanup query"
    );

    // Session 2's recreated generation-2 hash must be completely intact.
    assert_eq!(
        exec(&engine, &mut sess1, &["HGETALL", "h"]),
        RespValue::Map(vec![
            (RespValue::bulk("fresh1"), RespValue::bulk("v1")),
            (RespValue::bulk("fresh2"), RespValue::bulk("v2")),
        ])
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "fresh1"]),
        RespValue::bulk("v1")
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "fresh2"]),
        RespValue::bulk("v2")
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "old_f"]),
        RespValue::Null
    );

    // Subsequent explicit reclamation cleans up only the 1 retired gen-1 sub-row.
    let pk = schema::data_pk(&ks, b"h").unwrap();
    let reclaimed = engine.reclaim_retired_rows(&ks, b"h", 100).unwrap();
    assert_eq!(reclaimed, 1);
    assert_eq!(table.rows_for_pk(&pk).len(), 3); // M + 2 live gen-2 fields
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "fresh1"]),
        RespValue::bulk("v1")
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "fresh2"]),
        RespValue::bulk("v2")
    );
}

/// Generation-reuse ABA: `DEL` publishes tombstone `(v=1, r=2, t=D)` and pauses before cleanup;
/// another cleanup physically deletes the tombstone; Session 2 recreates the collection from
/// scratch reusing generation `v=1` and advancing to `r=2` (`t=H`). Resumed cleanup must be
/// fenced and leave the recreated generation-1 collection completely intact.
#[test]
fn del_cleanup_fenced_against_generation_reuse_aba() {
    let (engine, table, _clock) = make_engine(10_000);
    let mut sess1 = SessionState::new(1, "ns", "cl", false);
    let ks = sess1.keyspace();
    let pk = schema::data_pk(&ks, b"h").unwrap();

    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h", "old_f", "old_v"]),
        RespValue::integer(1)
    );

    let interleaved = Arc::new(AtomicBool::new(false));
    let interleaved_cb = interleaved.clone();
    let engine_cb = engine.clone();
    let table_cb = table.clone();
    let ks_cb = ks.clone();
    let pk_cb = pk.clone();
    table.set_before_query_hook(Box::new(move || {
        // Another cleaner finishes reclaiming gen-1 + deletes tombstone M, leaving 0 rows.
        let reclaimed = engine_cb.reclaim_retired_rows(&ks_cb, b"h", 100).unwrap();
        assert_eq!(reclaimed, 1);
        assert!(table_cb.rows_for_pk(&pk_cb).is_empty());

        // Session 2 recreates `h` from empty partition -> reuses v=1, then bumps r=2!
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["HSET", "h", "reuse1", "v1"]),
            RespValue::integer(1)
        );
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["HSET", "h", "reuse2", "v2"]),
            RespValue::integer(1)
        );
        interleaved_cb.store(true, Ordering::SeqCst);
    }));

    assert_eq!(
        exec(&engine, &mut sess1, &["DEL", "h"]),
        RespValue::integer(1)
    );
    assert!(interleaved.load(Ordering::SeqCst));

    // Recreated gen-1 hash must survive completely intact despite matching v=1 and r=2.
    assert_eq!(table.rows_for_pk(&pk).len(), 3); // M + 2 live gen-1 fields
    assert_eq!(
        exec(&engine, &mut sess1, &["HGETALL", "h"]),
        RespValue::Map(vec![
            (RespValue::bulk("reuse1"), RespValue::bulk("v1")),
            (RespValue::bulk("reuse2"), RespValue::bulk("v2")),
        ])
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "reuse1"]),
        RespValue::bulk("v1")
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h", "reuse2"]),
        RespValue::bulk("v2")
    );
}

/// Root-reaped orphan cleanup (`raw_meta = None`) paused right before its delete transaction
/// must abort cleanly if a concurrent session recreates the collection in the meantime.
#[test]
fn root_reaped_reclaim_fenced_against_concurrent_recreation() {
    let (engine, table, clock) = make_engine(10_000);
    let mut sess1 = SessionState::new(1, "ns", "cl", false);
    let ks = sess1.keyspace();
    let pk = schema::data_pk(&ks, b"h_reaped").unwrap();

    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h_reaped", "stale", "v0"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["EXPIRE", "h_reaped", "5"]),
        RespValue::integer(1)
    );
    clock.advance_ms(6_000);
    assert!(table.reap_expired_ttl_secs(clock.now_ms() / 1_000) >= 1);
    assert_eq!(table.rows_for_pk(&pk).len(), 1); // Only orphan gen-1 sub-row remains

    // Pause reclaim right before its fenced TransactWrite and let Session 2 recreate the hash.
    let interleaved = Arc::new(AtomicBool::new(false));
    let interleaved_cb = interleaved.clone();
    let engine_cb = engine.clone();
    table.set_before_write_hook(Box::new(move || {
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["HSET", "h_reaped", "live", "ok"]),
            RespValue::integer(1)
        );
        interleaved_cb.store(true, Ordering::SeqCst);
    }));

    let reclaimed = engine.reclaim_retired_rows(&ks, b"h_reaped", 100).unwrap();
    assert!(interleaved.load(Ordering::SeqCst));
    assert_eq!(
        reclaimed, 0,
        "stale raw_meta=None reclaim must abort on ConditionCheck conflict"
    );

    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h_reaped", "live"]),
        RespValue::bulk("ok")
    );
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h_reaped", "stale"]),
        RespValue::Null
    );

    // Next reclaim sees live M at gen 2 and cleans up only the gen-1 orphan.
    assert_eq!(
        engine.reclaim_retired_rows(&ks, b"h_reaped", 100).unwrap(),
        1
    );
    assert_eq!(table.rows_for_pk(&pk).len(), 2);
}

/// Multi-chunk fenced reclamation (> 99 sub-rows) atomically deletes all retired sub-rows
/// and the tombstone root leaving zero orphan rows.
#[test]
fn multi_chunk_fenced_reclaim_leaves_zero_orphans() {
    let (engine, table, _clock) = make_engine(10_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let ks = sess.keyspace();
    let pk = schema::data_pk(&ks, b"big_hash").unwrap();

    for i in 0..120 {
        let f = format!("f{i:03}");
        let v = format!("v{i:03}");
        assert_eq!(
            exec(&engine, &mut sess, &["HSET", "big_hash", &f, &v]),
            RespValue::integer(1)
        );
    }
    assert_eq!(table.rows_for_pk(&pk).len(), 121);

    assert_eq!(
        exec(&engine, &mut sess, &["DEL", "big_hash"]),
        RespValue::integer(1)
    );
    assert_eq!(
        table.rows_for_pk(&pk).len(),
        0,
        "all 120 retired sub-rows and tombstone M must be reclaimed with zero orphans"
    );
}

/// Two-session ABA regression spanning tombstone removal and same-type recreation without TTL:
/// Session 1 reads a live hash (`v=1, r=1, t=H, exp_ms=None`) and pauses before its conditional
/// write. Session 2 deletes the hash (tombstone + cleanup removes `M`, leaving 0 rows) and
/// recreates a hash without TTL (restarting `v=1, r=1, t=H, exp_ms=None`, but with a fresh
/// lifetime identifier `inc`). Session 1's stale mutation must fail the CAS fence, retry against
/// the recreated hash, and never publish metadata computed from the old hash's fields.
#[test]
fn same_type_recreation_after_tombstone_removal_fences_stale_mutation() {
    let (engine, table, _clock) = make_engine(10_000);
    let mut sess1 = SessionState::new(1, "ns", "cl", false);
    let ks = sess1.keyspace();

    // Case 1: Stale `HSET` updating an existing field in lifetime 1 (`existing_count = 1`,
    // `len = 1`) must not pass the fence on lifetime 2 (`fresh_f`, `len = 1`) and corrupt `HLEN`.
    let pk1 = schema::data_pk(&ks, b"h_aba").unwrap();
    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h_aba", "old_f", "old_v"]),
        RespValue::integer(1)
    );
    let old_meta = schema::parse_meta(
        table
            .rows_for_pk(&pk1)
            .into_iter()
            .find(|(sk, _)| sk == schema::META_SK)
            .map(|(_, item)| item)
            .expect("old meta"),
    )
    .unwrap();

    let interleaved = Arc::new(AtomicBool::new(false));
    let interleaved_cb = interleaved.clone();
    let engine_cb = engine.clone();
    let table_cb = table.clone();
    let pk1_cb = pk1.clone();
    table.set_before_write_hook(Box::new(move || {
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["DEL", "h_aba"]),
            RespValue::integer(1)
        );
        assert!(
            table_cb.rows_for_pk(&pk1_cb).is_empty(),
            "DEL cleanup must remove tombstone M so recreation restarts v=1, r=1"
        );
        assert_eq!(
            exec(
                &engine_cb,
                &mut sess2,
                &["HSET", "h_aba", "fresh_f", "fresh_v"]
            ),
            RespValue::integer(1)
        );
        interleaved_cb.store(true, Ordering::SeqCst);
    }));

    // In lifetime 1, `old_f` already existed (would have returned 0 and published len=1).
    // After fencing and retrying against lifetime 2, `old_f` is new -> returns 1 and len=2.
    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h_aba", "old_f", "stale_v"]),
        RespValue::integer(1)
    );
    assert!(interleaved.load(Ordering::SeqCst));
    assert_eq!(
        exec(&engine, &mut sess1, &["HGETALL", "h_aba"]),
        RespValue::Map(vec![
            (RespValue::bulk("fresh_f"), RespValue::bulk("fresh_v")),
            (RespValue::bulk("old_f"), RespValue::bulk("stale_v")),
        ])
    );
    let new_meta = schema::parse_meta(
        table
            .rows_for_pk(&pk1)
            .into_iter()
            .find(|(sk, _)| sk == schema::META_SK)
            .map(|(_, item)| item)
            .expect("new meta"),
    )
    .unwrap();
    assert_eq!(old_meta.version, 1);
    assert_eq!(new_meta.version, 1);
    assert_eq!(
        new_meta.len, 2,
        "recreated hash metadata len must reflect both fields rather than stale len=1"
    );
    assert_ne!(
        old_meta.incarnation, new_meta.incarnation,
        "recreated key lifetime must allocate a distinct incarnation identifier"
    );

    // Case 2: Stale `HDEL` of the sole field in lifetime 1 (planning to tombstone `M`) must not
    // pass the fence and tombstone Session 2's recreated hash.
    let pk2 = schema::data_pk(&ks, b"h_aba_del").unwrap();
    assert_eq!(
        exec(
            &engine,
            &mut sess1,
            &["HSET", "h_aba_del", "old_f", "old_v"]
        ),
        RespValue::integer(1)
    );
    let interleaved2 = Arc::new(AtomicBool::new(false));
    let interleaved2_cb = interleaved2.clone();
    let engine_cb2 = engine.clone();
    let table_cb2 = table.clone();
    let pk2_cb = pk2.clone();
    table.set_before_write_hook(Box::new(move || {
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb2, &mut sess2, &["DEL", "h_aba_del"]),
            RespValue::integer(1)
        );
        assert!(table_cb2.rows_for_pk(&pk2_cb).is_empty());
        assert_eq!(
            exec(
                &engine_cb2,
                &mut sess2,
                &["HSET", "h_aba_del", "fresh_f", "fresh_v"]
            ),
            RespValue::integer(1)
        );
        interleaved2_cb.store(true, Ordering::SeqCst);
    }));

    assert_eq!(
        exec(&engine, &mut sess1, &["HDEL", "h_aba_del", "old_f"]),
        RespValue::integer(0)
    );
    assert!(interleaved2.load(Ordering::SeqCst));
    let new_meta2 = schema::parse_meta(
        table
            .rows_for_pk(&pk2)
            .into_iter()
            .find(|(sk, _)| sk == schema::META_SK)
            .map(|(_, item)| item)
            .expect("recreated h_aba_del meta"),
    )
    .unwrap();
    assert_eq!(new_meta2.kind, schema::KeyType::Hash);
    assert_eq!(new_meta2.len, 1);
    assert_eq!(
        exec(&engine, &mut sess1, &["HGET", "h_aba_del", "fresh_f"]),
        RespValue::bulk("fresh_v")
    );
}
