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
fn quota_enforcer_sync_rules_headroom_and_removal_preserve_counters() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    assert!(!enforcer.has_rules());

    let s_bucket = QuotaScope::bucket("analytics");
    let s_tenant = QuotaScope::tenant("acme");
    let rule_1k = QuotaRule {
        soft_bytes: Some(600),
        hard_bytes: Some(1_000),
        max_iops: Some(2),
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    enforcer.sync_rules(
        &[(s_bucket.clone(), rule_1k), (s_tenant.clone(), rule_1k)],
        0,
    )?;
    assert!(enforcer.has_rules() && enforcer.has_scope(&s_bucket) && enforcer.has_scope(&s_tenant));

    enforcer.apply_usage_delta(&s_bucket, 700, 700)?;
    assert_eq!(enforcer.headroom_bytes(&s_bucket, 0), Some(300));
    assert_eq!(enforcer.headroom_bytes(&s_bucket, 200), Some(500));

    // Exhaust IOPS tokens on s_bucket; syncing the same max_iops must NOT reset the bucket.
    assert!(enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(!enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());

    // Invalid rule snapshot must fail closed without mutating existing rules or counters.
    let bad = QuotaRule {
        soft_bytes: Some(2_000),
        hard_bytes: Some(1_000),
        max_iops: None,
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    assert!(enforcer.sync_rules(&[(s_bucket.clone(), bad)], 10).is_err());
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 700);
    assert!(enforcer.has_scope(&s_tenant));

    // Raise hard_bytes on s_bucket and lift s_tenant completely.
    let raised = QuotaRule {
        hard_bytes: Some(2_000),
        ..rule_1k
    };
    enforcer.sync_rules(&[(s_bucket.clone(), raised)], 0)?;
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 700);
    assert_eq!(enforcer.headroom_bytes(&s_bucket, 0), Some(1_300));
    assert!(!enforcer.has_scope(&s_tenant));
    // Unchanged max_iops token bucket stays depleted at t=0 until time advances.
    assert!(!enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(
        enforcer
            .admit_write(&s_bucket, 0, 0, 0, 1_000)?
            .is_allowed()
    );

    // Seed explicit usage & remove rule.
    assert!(enforcer.set_usage(&s_bucket, 400, 400));
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 400);
    assert!(enforcer.remove_rule(&s_bucket));
    assert!(!enforcer.has_rules());
    assert!(enforcer.try_apply_usage_delta(&s_bucket, 10, 10).is_none());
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

#[test]
fn quota_and_ilm_decouple_cleanly_behind_pool_storage_access_port() -> Result<()> {
    use crate::{Pool, PoolStorageAccess};
    use std::{sync::Arc, time::Duration};

    struct FencedPort {
        fenced: bool,
        draining: bool,
        capacity: u64,
        committed: u64,
    }

    impl PoolStorageAccess for FencedPort {
        fn is_fenced(&self) -> bool {
            self.fenced
        }
        fn is_draining(&self) -> bool {
            self.draining
        }
        fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn snapshot(&self) -> Result<volume::Snapshot> {
            Err(model::Error::ResourceExhausted("unused".into()))
        }
        fn limits(&self) -> volume::Limits {
            volume::Limits::default()
        }
        fn storage_stats(&self) -> Result<volume::device::Stats> {
            Ok(volume::device::Stats {
                id: [1u8; 16],
                generation: 1,
                app_root: None,
                devices: vec![volume::device::DeviceStats {
                    path: std::path::PathBuf::from("fake.img"),
                    probe_error: None,
                    id: 0,
                    uuid: [2u8; 16],
                    capacity: self.capacity,
                    observed_capacity: self.capacity,
                    committed_tail: self.committed,
                    append_tail: self.committed,
                    logical_sector: 4096,
                    physical_sector: 4096,
                    image: true,
                }],
                append_only: true,
                buffered_io: false,
                fenced: self.fenced,
            })
        }
        fn reserve_memory(&self, _: usize) -> Result<volume::budget::MemoryLease> {
            Err(model::Error::ResourceExhausted("unused".into()))
        }
        fn write_tx(
            &self,
            _: &mut dyn FnMut(&mut volume::Transaction<'_>) -> Result<()>,
        ) -> Result<()> {
            Err(model::Error::ResourceExhausted("unused".into()))
        }
        fn write_tx_wait(
            &self,
            _: Duration,
            _: &mut dyn FnMut(&mut volume::Transaction<'_>) -> Result<()>,
        ) -> Result<()> {
            Err(model::Error::ResourceExhausted("unused".into()))
        }
        fn raw_volume_store(&self) -> Arc<volume::Store> {
            unreachable!("not used by quota_ilm")
        }
    }

    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::volume("vol-1");
    enforcer.set_rule(
        scope.clone(),
        QuotaRule {
            soft_bytes: Some(10_000),
            hard_bytes: Some(20_000),
            max_iops: Some(100),
            max_bandwidth_bps: None,
            warn_at_pct: 80,
        },
        0,
    )?;

    let fenced = FencedPort {
        fenced: true,
        draining: false,
        capacity: 64 << 20,
        committed: 1 << 20,
    };
    assert_eq!(
        QuotaEnforcer::storage_capacity(&fenced)?,
        (1 << 20, 64 << 20)
    );
    assert!(matches!(
        enforcer.admit_write_for_storage(&fenced, &scope, 512, 512, 512, 10),
        Err(model::Error::ResourceExhausted(_))
    ));

    let rules = vec![IlmRule {
        id: "r1".into(),
        prefix: "logs/".into(),
        action: IlmAction::Expire { after_days: 1 },
        enabled: true,
    }];
    let objects = vec![IlmObject {
        dataset_id: 1,
        key: "logs/old.txt".into(),
        created_at_ms: 0,
        size_bytes: 128,
        storage_class: IlmStorageClass::Hot,
    }];
    assert!(
        IlmEvaluator::evaluate_for_storage(&fenced, &rules, &objects, 10 * MS_PER_DAY)?
            .to_expire
            .is_empty()
    );

    // Real Pool implements PoolStorageAccess cleanly too.
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("quota-port.img"),
        64 << 20,
        volume::Limits::default(),
    )?;
    let (_, cap) = QuotaEnforcer::storage_capacity(&pool)?;
    assert!(cap >= 64 << 20);
    assert!(
        enforcer
            .admit_write_for_storage(&pool, &scope, 512, 512, 512, 10)?
            .is_allowed()
    );
    assert_eq!(
        IlmEvaluator::evaluate_for_storage(&pool, &rules, &objects, 10 * MS_PER_DAY)?
            .to_expire
            .len(),
        1
    );
    Ok(())
}
