//! Focused regression tests for #1015: finite progress for oversized charges, explicit burst and
//! zero-charge-on-refusal semantics across IOPS/bandwidth buckets and multiple scopes, and
//! bounded streaming read budgets.

use super::*;
use std::time::Duration;

fn rate_rule(max_iops: Option<u64>, max_bandwidth_bps: Option<u64>) -> QuotaRule {
    QuotaRule {
        soft_bytes: None,
        hard_bytes: None,
        max_iops,
        max_bandwidth_bps,
        warn_at_pct: 80,
    }
}

#[test]
fn oversized_bandwidth_charge_makes_finite_progress_at_configured_rate() -> Result<()> {
    for (rate_bps, charge_bytes) in [(1_000u64, 2_500u64), (4_096, 16_384)] {
        let enforcer = QuotaEnforcer::new();
        let scope = QuotaScope::bucket("oversized");
        enforcer.set_rule(scope.clone(), rate_rule(Some(10), Some(rate_bps)), 0)?;

        // First oversized write (> 1s burst) succeeds at t=0 and carries overshoot as refill debt.
        let mut now_ms = 0u64;
        let first = enforcer.admit_write(&scope, 0, 0, charge_bytes, now_ms)?;
        assert!(first.is_allowed());

        // Immediate retry is throttled with finite retry_after_ms and does not charge IOPS.
        let throttled = enforcer.admit_write(&scope, 0, 0, charge_bytes, now_ms)?;
        let RateLimitDecision::Throttled { retry_after_ms } = throttled.bandwidth_limit else {
            panic!("expected bandwidth throttle while in debt");
        };
        assert!(retry_after_ms > 0 && retry_after_ms < u64::MAX);

        // Repeatedly advance by retry_after_ms to drive 3 more oversized writes at the exact rate.
        let mut admitted_bytes = charge_bytes;
        for _ in 0..3 {
            let adm = enforcer.admit_write(&scope, 0, 0, charge_bytes, now_ms)?;
            let RateLimitDecision::Throttled { retry_after_ms } = adm.bandwidth_limit else {
                panic!("expected throttle before refill completes");
            };
            assert!(retry_after_ms > 0 && retry_after_ms < u64::MAX);
            now_ms += retry_after_ms;
            let ok = enforcer.admit_write(&scope, 0, 0, charge_bytes, now_ms)?;
            assert!(
                ok.is_allowed(),
                "oversized charge must succeed after refill"
            );
            admitted_bytes += charge_bytes;
        }

        // 4 writes of `charge_bytes`: initial write at t=0, next 3 paced over 3 * (charge / rate).
        let expected_elapsed_ms = 3 * (charge_bytes * 1_000 / rate_bps);
        assert_eq!(admitted_bytes, 4 * charge_bytes);
        assert_eq!(now_ms, expected_elapsed_ms);
    }
    Ok(())
}

#[test]
fn refused_rate_limit_checks_leave_zero_partial_charges_across_buckets_and_scopes() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let s_iops = QuotaScope::bucket("iops-tight");
    let s_bw = QuotaScope::bucket("bw-tight");
    let s_wide = QuotaScope::tenant("wide");

    enforcer.set_rule(s_iops.clone(), rate_rule(Some(1), Some(1_000)), 0)?;
    enforcer.set_rule(s_bw.clone(), rate_rule(Some(10), Some(500)), 0)?;
    enforcer.set_rule(s_wide.clone(), rate_rule(Some(2), Some(1_000)), 0)?;

    // Exhaust IOPS on s_iops with 0 bytes; then attempt (1 iop, 400 bytes) -> IOPS throttles and
    // must NOT debit the 1_000-byte bandwidth bucket.
    assert_eq!(
        enforcer.check_rate_limit(&s_iops, 1, 0, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    let (iops_dec, bw_dec) = enforcer.check_rate_limit(&s_iops, 1, 400, 0)?;
    assert!(matches!(iops_dec, RateLimitDecision::Throttled { .. }));
    assert_eq!(bw_dec, RateLimitDecision::Allow);
    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_iops), 0),
        Some(1_000)
    );

    // Exhaust bandwidth on s_bw with 0 iops; then attempt (1 iop, 100 bytes) -> bandwidth
    // throttles and must leave IOPS intact on s_bw.
    assert_eq!(
        enforcer.check_rate_limit(&s_bw, 0, 500, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    let (iops_dec, bw_dec) = enforcer.check_rate_limit(&s_bw, 1, 100, 0)?;
    assert_eq!(iops_dec, RateLimitDecision::Allow);
    assert!(matches!(bw_dec, RateLimitDecision::Throttled { .. }));
    // All 10 IOPS must remain available on s_bw.
    for _ in 0..10 {
        assert_eq!(
            enforcer.check_rate_limit(&s_bw, 1, 0, 0)?,
            (RateLimitDecision::Allow, RateLimitDecision::Allow)
        );
    }

    // Multi-scope check: s_wide allows an oversized 2_500-byte charge (going into debt), but
    // s_bw throttles (both IOPS and bandwidth depleted) -> s_wide must not be charged.
    let (iops_dec, bw_dec) =
        enforcer.check_rate_limits(&[s_wide.clone(), s_bw.clone()], 1, 2_500, 0)?;
    assert!(matches!(iops_dec, RateLimitDecision::Throttled { .. }));
    assert!(matches!(bw_dec, RateLimitDecision::Throttled { .. }));
    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_wide), 0),
        Some(1_000)
    );

    // Also test multi-scope bandwidth-only refusal where the second scope has IOPS available.
    let s_bw_only = QuotaScope::bucket("bw-only-tight");
    enforcer.set_rule(s_bw_only.clone(), rate_rule(Some(5), Some(100)), 0)?;
    assert_eq!(
        enforcer.check_rate_limit(&s_bw_only, 0, 100, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    let (iops_dec, bw_dec) =
        enforcer.check_rate_limits(&[s_wide.clone(), s_bw_only], 1, 2_500, 0)?;
    assert_eq!(iops_dec, RateLimitDecision::Allow);
    assert!(matches!(bw_dec, RateLimitDecision::Throttled { .. }));
    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_wide), 0),
        Some(1_000)
    );
    // Both IOPS tokens on s_wide remain intact.
    assert_eq!(
        enforcer.check_rate_limit(&s_wide, 1, 0, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    assert_eq!(
        enforcer.check_rate_limit(&s_wide, 1, 0, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );

    // Duplicate scopes in one call are deduplicated and charged only once.
    let s_dup = QuotaScope::tenant("dup");
    enforcer.set_rule(s_dup.clone(), rate_rule(Some(1), Some(1_000)), 0)?;
    assert_eq!(
        enforcer.check_rate_limits(&[s_dup.clone(), s_dup.clone()], 1, 600, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_dup), 0),
        Some(400)
    );
    Ok(())
}

#[test]
fn bandwidth_read_budget_tracks_minimum_available_and_grants_wait_when_empty() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let s_unbounded = QuotaScope::bucket("unbounded");
    let s_fast = QuotaScope::bucket("fast");
    let s_slow = QuotaScope::tenant("slow");

    enforcer.set_rule(s_unbounded.clone(), rate_rule(Some(10), None), 0)?;
    enforcer.set_rule(s_fast.clone(), rate_rule(None, Some(8_000)), 0)?;
    enforcer.set_rule(s_slow.clone(), rate_rule(None, Some(2_000)), 0)?;

    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_unbounded), 0),
        None
    );
    assert_eq!(
        enforcer.bandwidth_read_budget(&[s_fast.clone(), s_slow.clone()], 0),
        Some(2_000)
    );

    // Deplete s_slow completely -> no bytes can be granted until refill.
    assert_eq!(
        enforcer.check_rate_limit(&s_slow, 0, 2_000, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    assert_eq!(
        enforcer.bandwidth_read_budget(&[s_fast.clone(), s_slow.clone()], 0),
        Some(0)
    );
    assert_eq!(
        enforcer.grant_stream_bandwidth(&[s_fast.clone(), s_slow.clone()], 10_000, 0),
        Err(Duration::from_millis(1))
    );
    assert_eq!(
        enforcer.bandwidth_read_budget(std::slice::from_ref(&s_fast), 0),
        Some(8_000)
    );

    // Advance 250ms -> s_slow refills 500 bytes.
    assert_eq!(
        enforcer.bandwidth_read_budget(&[s_fast.clone(), s_slow.clone()], 250),
        Some(500)
    );
    assert_eq!(
        enforcer.grant_stream_bandwidth(&[s_fast.clone(), s_slow.clone()], 10_000, 250),
        Ok(500)
    );
    assert_eq!(
        enforcer.bandwidth_read_budget(&[s_fast, s_slow], 250),
        Some(0)
    );
    Ok(())
}

#[test]
fn refused_admission_is_isolated_from_overlapping_admission_and_refill() -> Result<()> {
    use std::{sync::Barrier, thread, time::Instant};

    let enforcer = QuotaEnforcer::new();
    let wide = QuotaScope::bucket("a-wide");
    let tight = QuotaScope::bucket("z-tight");
    let unrelated = QuotaScope::bucket("unrelated");
    enforcer.set_rule(wide.clone(), rate_rule(Some(2), Some(1_000)), 0)?;
    enforcer.set_rule(tight.clone(), rate_rule(Some(1), Some(100)), 0)?;
    enforcer.set_rule(unrelated.clone(), rate_rule(None, Some(100)), 0)?;
    // Tight scope is in debt well beyond either concurrent timestamp.
    assert_eq!(
        enforcer.check_rate_limit(&tight, 1, 1_000, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );

    // With 600 bytes left in wide, the refused operation could otherwise tentatively
    // consume all of them before the overlapping refill caps the balance at burst.
    assert_eq!(
        enforcer.check_rate_limit(&wide, 0, 400, 0)?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );

    // Pin the later scope. A reversed-order request must acquire the wide lock first
    // (and retain it until the entire admission completes).
    let map = enforcer.scopes.read();
    let wide_entry = &map[&wide];
    let tight_entry = &map[&tight];
    let held = tight_entry.rate.lock();
    let ready = Barrier::new(3);
    thread::scope(|threads| -> Result<()> {
        let refused =
            threads.spawn(|| enforcer.check_rate_limits(&[tight.clone(), wide.clone()], 1, 600, 0));
        let start = Instant::now();
        while !wide_entry.rate.is_locked() {
            if start.elapsed() > Duration::from_secs(5) {
                drop(held);
                panic!("multi-scope admission did not acquire its first scope");
            }
            thread::yield_now();
        }

        let other = threads.spawn(|| {
            ready.wait();
            enforcer.check_rate_limit(&wide, 1, 750, 500)
        });
        let observed = threads.spawn(|| {
            ready.wait();
            enforcer.bandwidth_read_budget(std::slice::from_ref(&wide), 500)
        });
        ready.wait();
        // Unrelated scopes need not wait behind a blocked multi-scope check.
        let disjoint = enforcer.grant_stream_bandwidth(&[unrelated], 100, 500);
        drop(held);
        assert_eq!(disjoint, Ok(100));

        let (iops, bw) = refused.join().unwrap()?;
        assert!(matches!(iops, RateLimitDecision::Throttled { .. }));
        assert!(matches!(bw, RateLimitDecision::Throttled { .. }));
        assert_eq!(
            other.join().unwrap()?,
            (RateLimitDecision::Allow, RateLimitDecision::Allow)
        );
        // The observation can serialize before or after the admitted debit, but must
        // never see a tentative debit, nor can refill of the refused check create credit.
        assert!(matches!(observed.join().unwrap(), Some(1_000 | 250)));
        assert_eq!(
            enforcer.bandwidth_read_budget(std::slice::from_ref(&wide), 500),
            Some(250)
        );
        assert_eq!(
            enforcer.check_rate_limit(&wide, 1, 250, 500)?,
            (RateLimitDecision::Allow, RateLimitDecision::Allow)
        );
        assert_eq!(
            enforcer.bandwidth_read_budget(std::slice::from_ref(&wide), 500),
            Some(0)
        );
        assert!(matches!(
            enforcer.check_rate_limit(&wide, 1, 0, 500)?.0,
            RateLimitDecision::Throttled { .. }
        ));
        Ok(())
    })
}
