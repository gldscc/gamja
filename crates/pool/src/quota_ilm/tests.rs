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
    assert_eq!(
        enforcer.check_capacity(&scope, 10, 601)?,
        QuotaDecision::RejectHardLimit
    );

    let (a1, a2, a3) = (
        enforcer.admit_write(&scope, 10, 10, 400, 0)?,
        enforcer.admit_write(&scope, 10, 10, 400, 0)?,
        enforcer.admit_write(&scope, 10, 10, 100, 0)?,
    );
    assert!(
        a1.is_allowed()
            && a2.is_allowed()
            && !a3.is_allowed()
            && matches!(a3.iops_limit, RateLimitDecision::Throttled { .. })
    );
    assert!(enforcer.admit_write(&scope, 10, 10, 500, 500)?.is_allowed());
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
    let obj = |key: &str, created_at_ms, size_bytes, storage_class| IlmObject {
        dataset_id: 1,
        key: key.into(),
        created_at_ms,
        size_bytes,
        storage_class,
    };
    let objects = vec![
        obj("\u{0082}ops/1m/foo", 0, 100, IlmStorageClass::Hot),
        obj("_gamja_ops/rollups/1", 0, 100, IlmStorageClass::Hot),
        obj("bucket/_gamja_ops/internal", 0, 100, IlmStorageClass::Hot),
        obj("logs/app.log", 0, 500, IlmStorageClass::Hot),
        obj(
            "data/archive.tar",
            30 * MS_PER_DAY,
            900,
            IlmStorageClass::Hot,
        ),
        obj("keep/pinned.bin", 0, 200, IlmStorageClass::Cold),
    ];

    let plan = IlmEvaluator::evaluate(&rules, &objects, 40 * MS_PER_DAY);
    assert!(
        is_internal_system_key(b"\x82ops/1m/foo")
            && is_internal_system_key(b"\x82ext/vec/1")
            && !is_internal_system_key(b"logs/app.log")
    );
    assert_eq!(
        (
            plan.skipped_internal,
            plan.to_expire.len(),
            plan.to_cold.len()
        ),
        (3, 1, 1)
    );
    assert_eq!(
        (plan.to_expire[0].key.as_str(), plan.to_cold[0].key.as_str()),
        ("logs/app.log", "data/archive.tar")
    );
}
