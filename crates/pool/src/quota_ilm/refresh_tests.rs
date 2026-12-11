//! Deterministic quota refresh regressions: constructor counts, retained state and atomic updates.

use super::{token_bucket::bucket_constructions, *};

fn rule() -> QuotaRule {
    QuotaRule {
        soft_bytes: Some(800),
        hard_bytes: Some(1_000),
        max_iops: Some(2),
        max_bandwidth_bps: Some(100),
        warn_at_pct: 80,
    }
}

const ALLOWED: (RateLimitDecision, RateLimitDecision) =
    (RateLimitDecision::Allow, RateLimitDecision::Allow);

fn throttled(retry_after_ms: u64) -> RateLimitDecision {
    RateLimitDecision::Throttled { retry_after_ms }
}

#[test]
fn unchanged_refresh_reuses_entries_and_preserves_counters() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scopes = [
        QuotaScope::tenant("tenant"),
        QuotaScope::bucket("bucket"),
        QuotaScope::volume("volume"),
        QuotaScope::tenant("other"),
    ];
    let rules: Vec<_> = scopes.iter().cloned().map(|s| (s, rule())).collect();
    let before = bucket_constructions();
    enforcer.sync_rules(&rules, 0)?;
    assert_eq!(bucket_constructions() - before, 8);
    let entry_addresses: Vec<_> = {
        let map = enforcer.scopes.read();
        scopes.iter().map(|s| std::ptr::from_ref(&map[s])).collect()
    };

    for scope in &scopes {
        assert!(enforcer.set_usage(scope, 100, 80));
        assert_eq!(enforcer.check_rate_limit(scope, 2, 250, 0)?, ALLOWED);
    }
    let hold = enforcer.try_reserve(&scopes, 70).unwrap();
    let before = bucket_constructions();

    // Order is immaterial. Neither snapshot nor single-rule refresh may reconstruct a limiter.
    let reversed: Vec<_> = rules.iter().rev().cloned().collect();
    enforcer.sync_rules(&reversed, 100)?;
    for scope in &scopes {
        assert_eq!(
            enforcer.check_rate_limit(scope, 1, 1, 100)?,
            (throttled(400), throttled(1_410))
        );
        enforcer.set_rule(scope.clone(), rule(), 200)?;
        assert_eq!(
            enforcer.check_rate_limit(scope, 1, 1, 200)?,
            (throttled(300), throttled(1_310))
        );
        assert_eq!(
            enforcer.usage(scope)?,
            QuotaUsage {
                logical_bytes: 100,
                physical_bytes: 80
            }
        );
        assert_eq!(enforcer.reserved_bytes(scope), 70);
    }
    assert_eq!(bucket_constructions() - before, 0);
    {
        let map = enforcer.scopes.read();
        for (scope, address) in scopes.iter().zip(entry_addresses) {
            assert_eq!(std::ptr::from_ref(&map[scope]), address);
        }
    }
    assert_eq!(enforcer.active_scopes().len(), 4);
    drop(hold);
    for scope in &scopes {
        assert_eq!(enforcer.reserved_bytes(scope), 0);
    }
    Ok(())
}

#[test]
fn both_refresh_paths_replace_only_changed_limits() -> Result<()> {
    for single_rule in [true, false] {
        let enforcer = QuotaEnforcer::new();
        let scope = QuotaScope::bucket("changed");
        let refresh = |rule, now| {
            if single_rule {
                enforcer.set_rule(scope.clone(), rule, now)
            } else {
                enforcer.sync_rules(&[(scope.clone(), rule)], now)
            }
        };
        refresh(rule(), 0)?;
        assert_eq!(enforcer.check_rate_limit(&scope, 2, 250, 0)?, ALLOWED);
        assert!(enforcer.set_usage(&scope, 100, 80));
        let hold = enforcer
            .try_reserve(std::slice::from_ref(&scope), 70)
            .unwrap();
        let before = bucket_constructions();
        let capacity_only = QuotaRule {
            hard_bytes: Some(2_000),
            ..rule()
        };
        refresh(capacity_only, 100)?;
        assert_eq!(bucket_constructions() - before, 0);
        assert_eq!(
            enforcer.check_rate_limit(&scope, 1, 1, 100)?,
            (throttled(400), throttled(1_410))
        );

        // Changed IOPS starts full while unchanged bandwidth keeps its refill debt.
        let iops_changed = QuotaRule {
            max_iops: Some(3),
            ..capacity_only
        };
        refresh(iops_changed, 100)?;
        assert_eq!(bucket_constructions() - before, 1);
        assert_eq!(enforcer.check_rate_limit(&scope, 3, 0, 100)?, ALLOWED);
        assert_eq!(
            enforcer.check_rate_limit(&scope, 1, 1, 100)?,
            (throttled(334), throttled(1_410))
        );

        // Changed bandwidth starts full while the IOPS bucket remains exhausted.
        let bw_changed = QuotaRule {
            max_bandwidth_bps: Some(200),
            ..iops_changed
        };
        refresh(bw_changed, 100)?;
        assert_eq!(bucket_constructions() - before, 2);
        assert_eq!(
            enforcer.check_rate_limit(&scope, 1, 1, 100)?,
            (throttled(334), RateLimitDecision::Allow)
        );
        assert_eq!(
            enforcer.bandwidth_read_budget(std::slice::from_ref(&scope), 100),
            Some(200)
        );

        // Removing both rates constructs nothing; restoring them starts fresh buckets.
        let unlimited = QuotaRule {
            max_iops: None,
            max_bandwidth_bps: None,
            ..bw_changed
        };
        refresh(unlimited, 100)?;
        assert_eq!(bucket_constructions() - before, 2);
        assert_eq!(enforcer.check_rate_limit(&scope, 10, 1_000, 100)?, ALLOWED);
        assert_eq!(
            enforcer.bandwidth_read_budget(std::slice::from_ref(&scope), 100),
            None
        );
        refresh(bw_changed, 100)?;
        assert_eq!(bucket_constructions() - before, 4);
        assert_eq!(enforcer.check_rate_limit(&scope, 3, 200, 100)?, ALLOWED);
        assert_eq!(enforcer.rule(&scope), Some(bw_changed));
        assert_eq!(
            enforcer.usage(&scope)?,
            QuotaUsage {
                logical_bytes: 100,
                physical_bytes: 80
            }
        );
        assert_eq!(enforcer.reserved_bytes(&scope), 70);
        drop(hold);
        assert_eq!(enforcer.reserved_bytes(&scope), 0);
    }
    Ok(())
}

#[test]
fn invalid_refresh_keeps_snapshot_and_duplicate_rules_reconcile_once() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::tenant("retained");
    let omitted = QuotaScope::tenant("omitted");
    let added = QuotaScope::bucket("added");
    enforcer.sync_rules(&[(scope.clone(), rule()), (omitted.clone(), rule())], 0)?;
    for s in [&scope, &omitted] {
        assert!(enforcer.set_usage(s, 100, 80));
        assert_eq!(enforcer.check_rate_limit(s, 2, 250, 0)?, ALLOWED);
    }
    let hold = enforcer
        .try_reserve(std::slice::from_ref(&scope), 70)
        .unwrap();
    let changed = QuotaRule {
        max_iops: Some(3),
        ..rule()
    };
    let invalid = QuotaRule {
        max_bandwidth_bps: Some(0),
        ..changed
    };
    let before = bucket_constructions();

    // Even the invalid intermediate duplicate must reject the whole snapshot.
    assert!(
        enforcer
            .sync_rules(
                &[
                    (scope.clone(), changed),
                    (added.clone(), rule()),
                    (scope.clone(), invalid),
                    (scope.clone(), rule()),
                ],
                0
            )
            .is_err()
    );
    assert!(enforcer.set_rule(scope.clone(), invalid, 0).is_err());
    assert_eq!(bucket_constructions() - before, 0);
    assert_eq!(
        enforcer.active_scopes(),
        vec![omitted.clone(), scope.clone()]
    );
    assert!(!enforcer.has_scope(&added));
    for s in [&scope, &omitted] {
        assert_eq!(enforcer.rule(s), Some(rule()));
        assert_eq!(
            enforcer.usage(s)?,
            QuotaUsage {
                logical_bytes: 100,
                physical_bytes: 80
            }
        );
        assert_eq!(
            enforcer.check_rate_limit(s, 1, 1, 0)?,
            (throttled(500), throttled(1_510))
        );
    }
    assert_eq!(enforcer.reserved_bytes(&scope), 70);

    // The last duplicate wins without constructing any transient changed buckets.
    enforcer.sync_rules(
        &[
            (scope.clone(), changed),
            (added.clone(), rule()),
            (scope.clone(), rule()),
        ],
        0,
    )?;
    assert_eq!(bucket_constructions() - before, 2); // only the new scope's limiters
    assert!(enforcer.has_scope(&added));
    assert!(!enforcer.has_scope(&omitted));
    assert_eq!(enforcer.rule(&scope), Some(rule()));
    assert_eq!(
        enforcer.check_rate_limit(&scope, 1, 1, 0)?,
        (throttled(500), throttled(1_510))
    );
    assert_eq!(enforcer.reserved_bytes(&scope), 70);

    // An empty snapshot removes all scopes. Recreating one starts fresh, even if a hold
    // still references the old ledger.
    enforcer.sync_rules(&[], 0)?;
    assert!(!enforcer.has_rules());
    assert!(enforcer.active_scopes().is_empty());
    enforcer.set_rule(scope.clone(), rule(), 0)?;
    assert!(enforcer.has_rules());
    assert_eq!(bucket_constructions() - before, 4);
    assert_eq!(enforcer.usage(&scope)?, QuotaUsage::default());
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    assert_eq!(enforcer.check_rate_limit(&scope, 2, 100, 0)?, ALLOWED);
    let new_hold = enforcer
        .try_reserve(std::slice::from_ref(&scope), 50)
        .unwrap();
    drop(hold);
    assert_eq!(enforcer.reserved_bytes(&scope), 50);
    drop(new_hold);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    Ok(())
}
