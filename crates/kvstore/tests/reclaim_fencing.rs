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
