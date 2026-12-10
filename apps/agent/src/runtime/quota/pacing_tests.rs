//! Regression coverage for #1015: buffered and streaming bandwidth pacing under a controlled
//! clock across rates and chunk sizes, and zero-charge multi-scope refusal semantics.

use super::{AgentQuotaRuntime, policy::QuotaCountingReader};
use crate::catalog::Catalog;
use contracts::{
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    ops::{QuotaRule, TenantQuota},
};
use model::{DatasetId, Error, Result, time::Clock};
use pool::{Pool, QuotaReservation, QuotaScope, RateLimitDecision};
use std::{
    io::{Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

struct ControlledClock(AtomicU64);

impl ControlledClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl Clock for ControlledClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

struct PacingFixture {
    clock: Arc<ControlledClock>,
    quota: Arc<AgentQuotaRuntime>,
    dataset: DatasetId,
    _approval: crate::lifecycle::ApprovalWorkers,
    _dir: tempfile::TempDir,
}

fn fixture(bucket_name: &str, quotas: &[TenantQuota]) -> Result<PacingFixture> {
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("pacing-quota.img");
    drop(Pool::create_image(
        &image,
        16 << 20,
        volume::Limits::default(),
    )?);
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[image],
        volume::Limits::default(),
    )?);
    let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner, Arc::clone(&router), &cfg, None, Arc::new(NoUploads))?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: bucket_name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let clock = ControlledClock::new(1_000);
    let quota = Arc::new(AgentQuotaRuntime::with_clock(
        router,
        catalog,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    quota.sync_from_quotas(quotas)?;
    Ok(PacingFixture {
        clock,
        quota,
        dataset: DatasetId(bucket.dataset),
        _approval: approval,
        _dir: dir,
    })
}

fn bw_quota(tenant_id: &str, max_iops: u64, max_bandwidth_bps: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 0,
            max_iops,
            max_bandwidth_bps,
            warn_at_pct: 80,
        },
    }
}

#[test]
fn buffered_and_streaming_writes_make_matching_progress_across_rates_and_chunk_sizes() -> Result<()>
{
    for rate_bps in [2_000u64, 4_096u64] {
        // 1. Buffered writes larger than the 1s burst (2.5x rate) make finite progress at rate_bps.
        let buffered_size = rate_bps * 5 / 2;
        let fix = fixture("buf-paced", &[bw_quota("bucket:buf-paced", 100, rate_bps)])?;
        let scopes = fix.quota.resolve_scopes(fix.dataset, false);

        // First oversized buffered write succeeds at t=1000ms (burst + 1.5s debt).
        let _r1 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;
        // Immediate retry is rejected without extending debt.
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        // Still throttled at +2499ms, then admitted at +2500ms (= buffered_size / rate_bps).
        fix.clock.advance(2_499);
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        fix.clock.advance(1);
        let _r2 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;

        // 2. Streaming writes via QuotaCountingReader make the same rate progress regardless of
        //    whether caller read buffers are smaller than, equal to, or much larger than burst.
        let total_stream_bytes = (rate_bps * 3) as usize;
        for caller_buf_len in [512usize, rate_bps as usize, 65_536usize] {
            let sfix = fixture(
                "stream-paced",
                &[bw_quota("bucket:stream-paced", 100, rate_bps)],
            )?;
            let scopes = sfix.quota.resolve_scopes(sfix.dataset, false);
            let mut reservation = QuotaReservation::default();
            let payload = vec![0x5Au8; total_stream_bytes];
            let mut cursor = Cursor::new(payload);
            let mut reader =
                QuotaCountingReader::new(&mut cursor, &sfix.quota, &scopes, &mut reservation, 0);

            let mut buf = vec![0u8; caller_buf_len];
            let mut read_total = 0usize;
            let mut elapsed_ms = 0u64;
            // Drain initial 1s burst at t=0, then step 250ms at a time until EOF.
            loop {
                let budget_so_far = rate_bps + (rate_bps * elapsed_ms / 1_000);
                if read_total < total_stream_bytes && read_total as u64 >= budget_so_far {
                    sfix.clock.advance(250);
                    elapsed_ms += 250;
                    continue;
                }
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                assert!(
                    n <= (rate_bps as usize).min(caller_buf_len),
                    "stream read chunk {n} exceeded min(burst={rate_bps}, buf={caller_buf_len})"
                );
                read_total += n;
            }
            assert_eq!(read_total, total_stream_bytes);
            assert!(reader.take_exceeded().is_none());
            // 3 * rate_bps total = 1s initial burst + 2s of refill at rate_bps.
            assert_eq!(elapsed_ms, 2_000);
        }
    }
    Ok(())
}

#[test]
fn multi_scope_refusal_leaves_non_throttled_scope_uncharged() -> Result<()> {
    let fix = fixture(
        "multi-scope",
        &[
            bw_quota("bucket:multi-scope", 2, 1_000),
            bw_quota("*", 1, 500),
        ],
    )?;
    let bucket_scope = QuotaScope::bucket("multi-scope");
    let wildcard_scope = QuotaScope::tenant("*");
    let scopes = vec![bucket_scope.clone(), wildcard_scope.clone()];

    // First 500-byte write consumes wildcard's full IOPS (1/1) and bandwidth (500/500),
    // and leaves bucket:multi-scope with 1 IOPS and 500 bytes.
    let _r1 = fix.quota.admit_known_write(fix.dataset, &scopes, 0, 500)?;

    // Second buffered write fails on wildcard; bucket:multi-scope must NOT be partially charged.
    assert!(matches!(
        fix.quota.admit_known_write(fix.dataset, &scopes, 0, 400),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // Streaming bandwidth refusal on wildcard also leaves bucket:multi-scope untouched.
    assert!(matches!(
        fix.quota.check_stream_bandwidth(&scopes, 400),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // bucket:multi-scope's remaining 1 IOPS and 500 bytes are still completely available.
    assert_eq!(
        fix.quota
            .enforcer()
            .check_rate_limit(&bucket_scope, 1, 500, fix.clock.now_ms())?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    Ok(())
}
