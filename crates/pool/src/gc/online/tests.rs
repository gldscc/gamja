use super::{compact::TokenBucket, *};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[test]
fn adaptive_threshold_tiers_and_bandwidth_scaling_match_pressure_bands() {
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(0),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(74),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(AdaptiveThresholdTier::Normal.live_ratio_threshold_pct(), 50);
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(75),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(84),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::Elevated.live_ratio_threshold_pct(),
        70
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(85),
        AdaptiveThresholdTier::High
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(100),
        AdaptiveThresholdTier::High
    );
    assert_eq!(AdaptiveThresholdTier::High.live_ratio_threshold_pct(), 85);

    // Normal uses lower background rate than Elevated/High while still throttled.
    let max_bw = 64 * 1024 * 1024;
    let normal_bw = AdaptiveThresholdTier::Normal.effective_bandwidth_bytes_per_sec(max_bw);
    let elevated_bw = AdaptiveThresholdTier::Elevated.effective_bandwidth_bytes_per_sec(max_bw);
    let high_bw = AdaptiveThresholdTier::High.effective_bandwidth_bytes_per_sec(max_bw);
    assert!(normal_bw < elevated_bw && elevated_bw < high_bw);
    assert_eq!(high_bw, max_bw);
}

#[test]
fn token_bucket_enforces_bandwidth_ceiling_and_respects_stop() -> Result<()> {
    let stop = AtomicBool::new(false);
    // 1 MiB/s rate with 64 KiB burst: consuming 192 KiB (burst + 128 KiB) must sleep >= 80ms.
    let mut bucket = TokenBucket::new(1024 * 1024, 64 * 1024);
    let deadline = Instant::now() + Duration::from_secs(5);
    let burst_sleep = bucket.acquire(64 * 1024, deadline, &stop)?;
    assert_eq!(burst_sleep, Duration::ZERO);
    let throttled_sleep = bucket.acquire(128 * 1024, deadline, &stop)?;
    assert!(
        throttled_sleep >= Duration::from_millis(80),
        "expected throttle sleep >= 80ms for 128 KiB @ 1 MiB/s, got {throttled_sleep:?}"
    );

    stop.store(true, Ordering::Release);
    assert!(matches!(
        bucket.acquire(4096, deadline, &stop),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}
