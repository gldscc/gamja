use super::*;
use crate::test_support::make_schema;
use std::sync::{
    Barrier,
    atomic::{AtomicUsize, Ordering},
};

fn test_schema(id: u64, name: &str, pk: &str) -> Arc<TableSchema> {
    let mut s = make_schema(id, name, false, 100, 100);
    s.key_schema.partition_key.name = pk.to_owned();
    Arc::new(s)
}

fn internal_err(msg: &str) -> DynamoError {
    DynamoError::new(DynamoErrorCode::InternalServerError, msg)
}

#[test]
fn singleflight_coalesces_concurrent_refreshes_and_converges_stale_callers() {
    let coalescer = Arc::new(SchemaRefreshCoalescer::new(
        16,
        SCHEMA_MISMATCH_REFRESH_COOLDOWN,
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let v2 = test_schema(2, "orders", "user_id");

    let c_leader = Arc::clone(&coalescer);
    let calls_leader = Arc::clone(&calls);
    let entered_leader = Arc::clone(&entered);
    let release_leader = Arc::clone(&release);
    let v2_leader = Arc::clone(&v2);
    let leader_handle = std::thread::spawn(move || {
        c_leader.refresh("orders", || {
            calls_leader.fetch_add(1, Ordering::SeqCst);
            entered_leader.wait();
            release_leader.wait();
            Ok(v2_leader)
        })
    });

    // Wait until the leader is inside `fetch` with no locks held.
    entered.wait();

    let mut waiters = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&coalescer);
        let cnt = Arc::clone(&calls);
        waiters.push(std::thread::spawn(move || {
            c.refresh("orders", || {
                cnt.fetch_add(1, Ordering::SeqCst);
                Err(internal_err("waiter must not invoke fetch"))
            })
        }));
    }

    // Wait deterministically until all 4 waiters have attached to the in-flight cell.
    coalescer.wait_for_waiters("orders", 4);
    release.wait();

    let leader_res = leader_handle.join().unwrap().unwrap().unwrap();
    assert!(Arc::ptr_eq(&leader_res, &v2));
    for h in waiters {
        let res = h.join().unwrap().unwrap().unwrap();
        assert!(Arc::ptr_eq(&res, &v2));
    }

    // Subsequent stale-V1 caller inside the 1s cooldown window also gets V2 with 0 RPCs.
    let cooldown_res = coalescer
        .refresh("orders", || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(internal_err("cooldown hit must not invoke fetch"))
        })
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&cooldown_res, &v2));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Local DDL invalidation clears cooldown and allows the next refresh.
    coalescer.invalidate("orders");
    let v3 = test_schema(3, "orders", "acct_id");
    let after_inv = coalescer
        .refresh("orders", || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::clone(&v3))
        })
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&after_inv, &v3));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn transient_error_does_not_poison_cooldown_and_wakes_waiters() {
    let coalescer = Arc::new(SchemaRefreshCoalescer::new(
        16,
        SCHEMA_MISMATCH_REFRESH_COOLDOWN,
    ));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let c_leader = Arc::clone(&coalescer);
    let e_leader = Arc::clone(&entered);
    let r_leader = Arc::clone(&release);
    let leader = std::thread::spawn(move || {
        c_leader.refresh("orders", || {
            e_leader.wait();
            r_leader.wait();
            Err(internal_err("transient rpc error"))
        })
    });

    entered.wait();
    let c_waiter = Arc::clone(&coalescer);
    let waiter = std::thread::spawn(move || {
        c_waiter.refresh("orders", || unreachable!("waiter joins leader"))
    });

    coalescer.wait_for_waiters("orders", 1);
    release.wait();

    assert!(leader.join().unwrap().is_err());
    assert!(waiter.join().unwrap().unwrap().is_none());

    // Immediately after transient failure, next caller is NOT blocked by cooldown.
    let v2 = test_schema(2, "orders", "pk");
    let recovered = coalescer
        .refresh("orders", || Ok(Arc::clone(&v2)))
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&recovered, &v2));
}

#[test]
fn leader_panic_wakes_waiters_and_does_not_poison_cooldown() {
    let coalescer = Arc::new(SchemaRefreshCoalescer::new(
        16,
        SCHEMA_MISMATCH_REFRESH_COOLDOWN,
    ));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let c_leader = Arc::clone(&coalescer);
    let e_leader = Arc::clone(&entered);
    let r_leader = Arc::clone(&release);
    let leader = std::thread::spawn(move || {
        let _ = c_leader.refresh("orders", || -> Result<Arc<TableSchema>, DynamoError> {
            e_leader.wait();
            r_leader.wait();
            panic!("simulated leader panic");
        });
    });

    entered.wait();
    let c_waiter = Arc::clone(&coalescer);
    let waiter = std::thread::spawn(move || {
        c_waiter.refresh("orders", || unreachable!("waiter joins leader"))
    });

    coalescer.wait_for_waiters("orders", 1);
    release.wait();

    assert!(leader.join().is_err());
    assert!(waiter.join().unwrap().unwrap().is_none());

    // Coalescer remains healthy and unpoisoned after leader unwind.
    let v2 = test_schema(2, "orders", "pk");
    let next = coalescer
        .refresh("orders", || Ok(Arc::clone(&v2)))
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&next, &v2));
}

#[test]
fn definitive_not_found_caches_cooldown_and_suppresses_repeat_rpcs() {
    let coalescer = SchemaRefreshCoalescer::new(16, SCHEMA_MISMATCH_REFRESH_COOLDOWN);
    let calls = AtomicUsize::new(0);
    let err = coalescer
        .refresh("missing", || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(DynamoError::new(
                DynamoErrorCode::ResourceNotFoundException,
                "table not found",
            ))
        })
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::ResourceNotFoundException);
    let second = coalescer
        .refresh("missing", || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(internal_err("must hit NotFound cooldown"))
        })
        .unwrap();
    assert!(second.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn waiter_timeout_and_capacity_bounds_never_wedge_or_grow_unbounded() {
    let coalescer = Arc::new(SchemaRefreshCoalescer::with_wait_timeout(
        1,
        SCHEMA_MISMATCH_REFRESH_COOLDOWN,
        Duration::from_millis(25),
    ));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let v1 = test_schema(1, "t1", "pk");

    let c_leader = Arc::clone(&coalescer);
    let e_leader = Arc::clone(&entered);
    let r_leader = Arc::clone(&release);
    let v1_leader = Arc::clone(&v1);
    let leader = std::thread::spawn(move || {
        c_leader.refresh("t1", || {
            e_leader.wait();
            r_leader.wait();
            Ok(v1_leader)
        })
    });

    entered.wait();
    // Second distinct table hits max_entries == 1 capacity cap and returns Ok(None) without RPC.
    let cap_hit = coalescer
        .refresh("t2", || {
            Err(internal_err("must not invoke when inflight full"))
        })
        .unwrap();
    assert!(cap_hit.is_none());

    // Waiter on "t1" times out cleanly after 25ms without wedging.
    let timed_out = coalescer
        .refresh("t1", || Err(internal_err("waiter must not invoke")))
        .unwrap();
    assert!(timed_out.is_none());

    release.wait();
    let res = leader.join().unwrap().unwrap().unwrap();
    assert!(Arc::ptr_eq(&res, &v1));
}

/// Finding 3: DDL invalidation fences any in-flight refresh so pre-DDL results cannot
/// populate cooldown or serve stale data to waiters, and post-DDL callers start a fresh flight.
#[test]
fn ddl_invalidation_fences_inflight_refresh_and_starts_fresh_post_ddl_flight() {
    let coalescer = Arc::new(SchemaRefreshCoalescer::new(16, Duration::from_secs(60)));
    let v1 = test_schema(1, "orders", "old_pk");
    let v2 = test_schema(2, "orders", "new_pk");

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    // Pre-DDL leader pauses inside fetch (simulating an in-flight pre-DDL DescribeTable).
    let pre_leader = {
        let c = Arc::clone(&coalescer);
        let e = Arc::clone(&entered);
        let r = Arc::clone(&release);
        let v1 = Arc::clone(&v1);
        std::thread::spawn(move || {
            c.refresh_outcome("orders", || {
                e.wait();
                r.wait();
                Ok(v1)
            })
        })
    };
    entered.wait();

    // Pre-DDL waiter joins the paused flight.
    let pre_waiter = {
        let c = Arc::clone(&coalescer);
        std::thread::spawn(move || {
            c.refresh_outcome("orders", || {
                Err(internal_err("pre-DDL waiter must not invoke fetch"))
            })
        })
    };
    coalescer.wait_for_waiters("orders", 1);

    // Local DDL invalidation happens while pre-DDL refresh is still paused.
    coalescer.invalidate("orders");

    // Pre-DDL waiter wakes immediately as Fenced (never observes stale v1).
    assert!(matches!(
        pre_waiter.join().unwrap().unwrap(),
        RefreshResult::Fenced
    ));

    // Post-DDL caller immediately starts a brand-new leader flight and caches v2.
    let post_calls = AtomicUsize::new(0);
    let post_res = coalescer
        .refresh_outcome("orders", || {
            post_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::clone(&v2))
        })
        .unwrap();
    assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    assert!(matches!(post_res, RefreshResult::Refreshed(ref s) if Arc::ptr_eq(s, &v2)));

    // Pre-DDL leader finally completes with stale v1: it MUST be fenced and MUST NOT
    // overwrite the post-DDL cooldown entry for v2.
    release.wait();
    assert!(matches!(
        pre_leader.join().unwrap().unwrap(),
        RefreshResult::Fenced
    ));

    let after = coalescer
        .refresh_outcome("orders", || {
            Err(internal_err("post-DDL v2 cooldown must remain intact"))
        })
        .unwrap();
    assert!(matches!(after, RefreshResult::Refreshed(ref s) if Arc::ptr_eq(s, &v2)));

    // Also verify a pre-DDL ResourceNotFoundException cannot poison post-DDL cooldown.
    let entered2 = Arc::new(Barrier::new(2));
    let release2 = Arc::new(Barrier::new(2));
    coalescer.invalidate("orders");
    let nf_leader = {
        let c = Arc::clone(&coalescer);
        let e = Arc::clone(&entered2);
        let r = Arc::clone(&release2);
        std::thread::spawn(move || {
            c.refresh_outcome("orders", || {
                e.wait();
                r.wait();
                Err(DynamoError::not_found("table deleted before create"))
            })
        })
    };
    entered2.wait();
    coalescer.invalidate("orders");
    release2.wait();
    assert!(matches!(
        nf_leader.join().unwrap().unwrap(),
        RefreshResult::Fenced
    ));

    let post_create = coalescer
        .refresh_outcome("orders", || Ok(Arc::clone(&v2)))
        .unwrap();
    assert!(matches!(post_create, RefreshResult::Refreshed(ref s) if Arc::ptr_eq(s, &v2)));
}
