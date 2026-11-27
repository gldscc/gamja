use super::*;

#[test]
fn quota_enforcer_tracks_usage_decisions_and_token_buckets() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::bucket("analytics");
    enforcer.set_rule(
        scope.clone(),
        QuotaRule {
            soft_bytes: Some(1_000),
            hard_bytes: Some(1_200),
            max_iops: Some(2),
            max_bandwidth_bps: Some(1_000),
            warn_at_pct: 80,
        },
        0,
    )?;

    assert_eq!(
        enforcer.check_capacity(&scope, 500, 500)?,
        QuotaDecision::Allow
    );
    enforcer.apply_usage_delta(&scope, 800, 600)?;
    assert_eq!(
        enforcer.check_capacity(&scope, 50, 50)?,
        QuotaDecision::WarnNearSoft
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 401, 100)?,
        QuotaDecision::RejectHardLimit
    );
    // Physical usage exceeding hard limit must also trigger RejectHardLimit.
    assert_eq!(
        enforcer.check_capacity(&scope, 10, 601)?,
        QuotaDecision::RejectHardLimit
    );

    // Token bucket allows 2 IOPS burst at t=0, throttles 3rd, then refills 1 token at t=500ms.
    let a1 = enforcer.admit_write(&scope, 10, 10, 400, 0)?;
    let a2 = enforcer.admit_write(&scope, 10, 10, 400, 0)?;
    let a3 = enforcer.admit_write(&scope, 10, 10, 100, 0)?;
    assert!(a1.is_allowed());
    assert!(a2.is_allowed());
    assert!(!a3.is_allowed());
    assert!(matches!(a3.iops_limit, RateLimitDecision::Throttled { .. }));

    let a4 = enforcer.admit_write(&scope, 10, 10, 500, 500)?;
    assert!(a4.is_allowed());
    Ok(())
}

#[test]
fn ilm_evaluator_skips_internal_prefixes_and_orders_deterministically() {
    let rules = vec![
        IlmRule {
            id: "r-cold".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold { after_days: 7 },
            enabled: true,
        },
        IlmRule {
            id: "r-expire".into(),
            prefix: "logs/".into(),
            action: IlmAction::Expire { after_days: 30 },
            enabled: true,
        },
        IlmRule {
            id: "r-disabled".into(),
            prefix: "keep/".into(),
            action: IlmAction::Expire { after_days: 1 },
            enabled: false,
        },
    ];
    let now_ms = 40 * MS_PER_DAY;
    let objects = vec![
        IlmObject {
            dataset_id: 1,
            key: "\u{0082}ops/1m/foo".into(),
            created_at_ms: 0,
            size_bytes: 100,
            storage_class: IlmStorageClass::Hot,
        },
        IlmObject {
            dataset_id: 1,
            key: "_gamja_ops/rollups/1".into(),
            created_at_ms: 0,
            size_bytes: 100,
            storage_class: IlmStorageClass::Hot,
        },
        IlmObject {
            dataset_id: 1,
            key: "bucket/_gamja_ops/internal".into(),
            created_at_ms: 0,
            size_bytes: 100,
            storage_class: IlmStorageClass::Hot,
        },
        IlmObject {
            dataset_id: 1,
            key: "logs/app.log".into(),
            created_at_ms: 0,
            size_bytes: 500,
            storage_class: IlmStorageClass::Hot,
        },
        IlmObject {
            dataset_id: 1,
            key: "data/archive.tar".into(),
            created_at_ms: 30 * MS_PER_DAY,
            size_bytes: 900,
            storage_class: IlmStorageClass::Hot,
        },
        IlmObject {
            dataset_id: 1,
            key: "keep/pinned.bin".into(),
            created_at_ms: 0,
            size_bytes: 200,
            storage_class: IlmStorageClass::Cold,
        },
    ];

    let plan = IlmEvaluator::evaluate(&rules, &objects, now_ms);
    assert!(is_internal_system_key(b"\x82ops/1m/foo"));
    assert!(is_internal_system_key(b"\x82ext/vec/1"));
    assert!(!is_internal_system_key(b"logs/app.log"));
    assert_eq!(plan.skipped_internal, 3);
    assert_eq!(plan.to_expire.len(), 1);
    assert_eq!(plan.to_expire[0].key, "logs/app.log");
    assert_eq!(plan.to_cold.len(), 1);
    assert_eq!(plan.to_cold[0].key, "data/archive.tar");
}
