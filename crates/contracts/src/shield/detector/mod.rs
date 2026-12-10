#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware burst detector consuming existing FastCDC/Zstd ratios.

mod signatures;
mod slots;
#[cfg(test)]
mod tests;

pub use signatures::{
    PRECOMPRESSED_EXTENSIONS, is_precompressed_format, is_ransom_note_key, is_ransomware_extension,
};

use super::types::{RansomwareAlertPayload, ShieldPolicy};
use arc_swap::ArcSwap;
use model::Result;
use parking_lot::Mutex;
use signatures::{PPM_SCALE, ratio_to_ppm};
use slots::{BUCKET_COUNT, ClaimOutcome, SlotBucket, SlotState, hash_principal_bucket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// Wait-free / lock-free fixed-size sliding-window burst detector.
///
/// Consumes `(raw_bytes, compressed_bytes)` already produced by the FastCDC/Zstd pipeline
/// with zero heap allocations and zero mutexes on the normal write path.
pub struct ShieldDetector {
    buckets: Box<[SlotBucket; BUCKET_COUNT]>,
    policy: ArcSwap<ShieldPolicy>,
    policy_lock: Mutex<()>,
    enabled: AtomicBool,
    has_exemptions: AtomicBool,
    ratio_floor_ppm: AtomicU64,
    min_burst_ops: AtomicU64,
    min_burst_bytes: AtomicU64,
    window_secs: AtomicU64,
    window_ms: AtomicU64,
    pre_infection_generation: AtomicU64,
    suspected_alerts_total: AtomicU64,
    unavailable_slot_observations_total: AtomicU64,
}

impl Default for ShieldDetector {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Input parameters for [`ShieldDetector::record_write`].
pub struct WriteObservation<'a> {
    pub principal: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub magic: &'a [u8],
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub is_overwrite_or_delete: bool,
    pub now_ms: u64,
}

impl ShieldDetector {
    /// Create a detector initialized with validated [`ShieldPolicy`].
    pub fn new(policy: ShieldPolicy) -> Result<Self> {
        policy.validate()?;
        let buckets = slots::try_alloc_slot_table()?;
        Ok(Self::from_parts(buckets, policy))
    }

    /// Create a detector using [`ShieldPolicy::default()`].
    pub fn with_defaults() -> Self {
        let policy = ShieldPolicy::default();
        let buckets = slots::alloc_slot_table_infallible();
        Self::from_parts(buckets, policy)
    }

    fn from_parts(buckets: Box<[SlotBucket; BUCKET_COUNT]>, policy: ShieldPolicy) -> Self {
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        let has_exemptions =
            !policy.exempt_principals.is_empty() || !policy.exempt_buckets.is_empty();
        Self {
            buckets,
            enabled: AtomicBool::new(policy.enabled),
            has_exemptions: AtomicBool::new(has_exemptions),
            ratio_floor_ppm: AtomicU64::new(floor_ppm),
            min_burst_ops: AtomicU64::new(u64::from(policy.min_burst_ops)),
            min_burst_bytes: AtomicU64::new(policy.min_burst_bytes),
            window_secs: AtomicU64::new(policy.window_secs),
            window_ms: AtomicU64::new(window_ms),
            policy: ArcSwap::from_pointee(policy),
            policy_lock: Mutex::new(()),
            pre_infection_generation: AtomicU64::new(0),
            suspected_alerts_total: AtomicU64::new(0),
            unavailable_slot_observations_total: AtomicU64::new(0),
        }
    }

    /// Returns `true` when shield burst detection is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Snapshot the current [`ShieldPolicy`].
    pub fn policy(&self) -> ShieldPolicy {
        self.policy.load().as_ref().clone()
    }

    /// Atomically update the active [`ShieldPolicy`].
    pub fn update_policy(&self, policy: ShieldPolicy) -> Result<()> {
        policy.validate()?;
        let _guard = self.policy_lock.lock();
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        let has_exemptions =
            !policy.exempt_principals.is_empty() || !policy.exempt_buckets.is_empty();
        self.enabled.store(policy.enabled, Ordering::Release);
        self.ratio_floor_ppm.store(floor_ppm, Ordering::Release);
        self.min_burst_ops
            .store(u64::from(policy.min_burst_ops), Ordering::Release);
        self.min_burst_bytes
            .store(policy.min_burst_bytes, Ordering::Release);
        self.window_secs
            .store(policy.window_secs, Ordering::Release);
        self.window_ms.store(window_ms, Ordering::Release);
        self.policy.store(Arc::new(policy));
        self.has_exemptions.store(has_exemptions, Ordering::Release);
        Ok(())
    }

    /// Returns `true` when `principal` or `bucket` matches an explicit policy exemption.
    ///
    /// Uses an atomic fast-path (`has_exemptions`) and wait-free `ArcSwap::load()` borrow so
    /// unconfigured policies and steady-state checks pay zero lock overhead.
    pub fn is_exempt(&self, principal: &str, bucket: &str) -> bool {
        if !self.has_exemptions.load(Ordering::Acquire) {
            return false;
        }
        self.policy.load().is_exempt(principal, bucket)
    }

    /// Update the latest known clean pre-infection store generation.
    pub fn set_pre_infection_generation(&self, generation: u64) {
        self.pre_infection_generation
            .store(generation, Ordering::Release);
    }

    /// Current tracked pre-infection generation.
    pub fn pre_infection_generation(&self) -> u64 {
        self.pre_infection_generation.load(Ordering::Acquire)
    }

    /// Total number of ransomware-suspected alerts emitted by this detector.
    pub fn suspected_alerts_total(&self) -> u64 {
        self.suspected_alerts_total.load(Ordering::Relaxed)
    }

    /// Total number of observations dropped because all probe slots for their
    /// `(principal, bucket)` were actively occupied by other identities.
    pub fn unavailable_slot_observations_total(&self) -> u64 {
        self.unavailable_slot_observations_total
            .load(Ordering::Relaxed)
    }

    /// Number of active `(principal, bucket)` sliding-window slots currently claimed.
    pub fn active_slot_count(&self) -> usize {
        self.buckets.iter().map(SlotBucket::occupied_count).sum()
    }

    /// Snapshot the active sliding-window `(burst_ops, raw_bytes, compressed_bytes)` for
    /// `(principal, bucket)` at `now_ms`.
    pub fn observed_window_totals(
        &self,
        principal: &str,
        bucket: &str,
        now_ms: u64,
    ) -> Option<(u64, u64, u64)> {
        let tag = hash_principal_bucket(principal, bucket);
        let window_ms = self.window_ms.load(Ordering::Relaxed);
        slots::with_active_slot(&self.buckets, tag, now_ms, window_ms, |slot| {
            Some((slot.burst_ops, slot.raw_bytes, slot.compressed_bytes))
        })
    }

    /// Record an object deletion in the `(principal, bucket)` sliding window.
    ///
    /// Performs zero heap allocations.
    pub fn record_delete(&self, principal: &str, bucket: &str, _key: &str, now_ms: u64) {
        if !self.enabled.load(Ordering::Relaxed) || self.is_exempt(principal, bucket) {
            return;
        }
        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let tag = hash_principal_bucket(principal, bucket);
        if matches!(
            slots::with_claimed_slot(&self.buckets, tag, now_ms, window_ms, |slot| {
                slot.delete_ops = slot.delete_ops.saturating_add(1);
            }),
            ClaimOutcome::TableSaturated
        ) {
            self.unavailable_slot_observations_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record a write's pre-computed `(raw_bytes, compressed_bytes)` on the hot path.
    ///
    /// Pure new object creations (`!is_overwrite_or_delete`, not a ransom note, and not a
    /// post-delete/post-overwrite extension-mutated write) are excluded from the burst counter.
    /// Performs zero heap allocations and zero mutex acquisitions on normal writes.
    pub fn record_write(&self, obs: WriteObservation<'_>) -> Option<RansomwareAlertPayload> {
        if !self.enabled.load(Ordering::Relaxed)
            || obs.raw_bytes == 0
            || self.is_exempt(obs.principal, obs.bucket)
        {
            return None;
        }

        let is_ransom_note = is_ransom_note_key(obs.key);
        let floor_ppm = u128::from(self.ratio_floor_ppm.load(Ordering::Relaxed));
        let clamped_compressed = obs.compressed_bytes.min(obs.raw_bytes);
        let is_high_entropy = u128::from(clamped_compressed).saturating_mul(PPM_SCALE)
            >= u128::from(obs.raw_bytes).saturating_mul(floor_ppm);
        if !is_ransom_note && !is_high_entropy {
            return None;
        }

        let is_ext_mutated = is_ransomware_extension(obs.key);
        if !is_ransom_note && is_precompressed_format(obs.key, obs.magic) {
            return None;
        }
        if !obs.is_overwrite_or_delete && !is_ransom_note && !is_ext_mutated {
            return None;
        }

        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let min_ops = self.min_burst_ops.load(Ordering::Relaxed);
        let min_bytes = self.min_burst_bytes.load(Ordering::Relaxed);
        let event = SlotWriteEvent {
            raw_bytes: obs.raw_bytes,
            clamped_compressed_bytes: clamped_compressed,
            mutation: WriteMutation::from_overwrite_or_delete(obs.is_overwrite_or_delete),
            extension: ExtensionMutation::from_matched(is_ext_mutated),
            ransom_note: RansomNoteMatch::from_matched(is_ransom_note),
        };
        let eval = SlotWriteEvaluation {
            event,
            now_ms: obs.now_ms,
            window_ms,
            min_ops,
            min_bytes,
            floor_ppm,
        };
        let (totals, signals) = self.apply_write_to_slot(obs.principal, obs.bucket, eval)?;

        self.suspected_alerts_total.fetch_add(1, Ordering::Relaxed);
        Some(self.build_alert_payload(&obs, totals, signals))
    }

    fn apply_write_to_slot(
        &self,
        principal: &str,
        bucket: &str,
        eval: SlotWriteEvaluation,
    ) -> Option<(SlotWriteTotals, SlotSignals)> {
        let tag = hash_principal_bucket(principal, bucket);
        match eval.event.lookup_mode() {
            SlotLookupMode::RequirePriorDestructiveActivity => {
                slots::with_active_slot(&self.buckets, tag, eval.now_ms, eval.window_ms, |slot| {
                    if slot.delete_ops == 0 && slot.overwrite_ops == 0 {
                        return None;
                    }
                    evaluate_slot_write(slot, eval)
                })
            }
            SlotLookupMode::LocateOrClaim => {
                match slots::with_claimed_slot(
                    &self.buckets,
                    tag,
                    eval.now_ms,
                    eval.window_ms,
                    |slot| evaluate_slot_write(slot, eval),
                ) {
                    ClaimOutcome::Applied(result) => result,
                    ClaimOutcome::StaleObservation => None,
                    ClaimOutcome::TableSaturated => {
                        self.unavailable_slot_observations_total
                            .fetch_add(1, Ordering::Relaxed);
                        None
                    }
                }
            }
        }
    }

    fn build_alert_payload(
        &self,
        obs: &WriteObservation<'_>,
        totals: SlotWriteTotals,
        signals: SlotSignals,
    ) -> RansomwareAlertPayload {
        let observed_ratio_pct = ((u128::from(totals.total_compressed_bytes).saturating_mul(100))
            / u128::from(totals.total_raw_bytes))
        .min(100) as u32;
        let sample_keys = if !obs.key.is_empty()
            && obs.key.len() <= 4096
            && !obs.key.chars().any(char::is_control)
        {
            vec![obs.key.to_owned()]
        } else {
            Vec::new()
        };

        RansomwareAlertPayload {
            principal_id: obs.principal.to_owned(),
            bucket: obs.bucket.to_owned(),
            burst_ops: u32::try_from(totals.ops).unwrap_or(u32::MAX),
            burst_bytes: totals.total_raw_bytes,
            observed_ratio_pct,
            window_secs: self.window_secs.load(Ordering::Relaxed),
            pre_infection_generation: self.pre_infection_generation.load(Ordering::Acquire),
            sample_keys,
            detected_at_ms: obs.now_ms,
            overwrite_ops: signals.overwrite_ops,
            delete_ops: signals.delete_ops,
            extension_mutated_ops: signals.extension_mutated_ops,
            ransom_note_detected: signals.ransom_note_detected,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteMutation {
    Create,
    OverwriteOrDelete,
}

impl WriteMutation {
    fn from_overwrite_or_delete(is_overwrite_or_delete: bool) -> Self {
        if is_overwrite_or_delete {
            Self::OverwriteOrDelete
        } else {
            Self::Create
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtensionMutation {
    None,
    RansomwareSuffix,
}

impl ExtensionMutation {
    fn from_matched(matched: bool) -> Self {
        if matched {
            Self::RansomwareSuffix
        } else {
            Self::None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RansomNoteMatch {
    None,
    Detected,
}

impl RansomNoteMatch {
    fn from_matched(matched: bool) -> Self {
        if matched { Self::Detected } else { Self::None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotLookupMode {
    RequirePriorDestructiveActivity,
    LocateOrClaim,
}

#[derive(Clone, Copy, Debug)]
struct SlotWriteEvaluation {
    event: SlotWriteEvent,
    now_ms: u64,
    window_ms: u64,
    min_ops: u64,
    min_bytes: u64,
    floor_ppm: u128,
}

/// Classified write event recorded atomically into a sliding-window [`SlotState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotWriteEvent {
    raw_bytes: u64,
    clamped_compressed_bytes: u64,
    mutation: WriteMutation,
    extension: ExtensionMutation,
    ransom_note: RansomNoteMatch,
}

impl SlotWriteEvent {
    fn lookup_mode(&self) -> SlotLookupMode {
        match (self.mutation, self.ransom_note) {
            (WriteMutation::Create, RansomNoteMatch::None) => {
                SlotLookupMode::RequirePriorDestructiveActivity
            }
            _ => SlotLookupMode::LocateOrClaim,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotWriteTotals {
    ops: u64,
    total_raw_bytes: u64,
    total_compressed_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertSeverity {
    Suspected,
    Definite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlertClaimRequest {
    now_ms: u64,
    window_ms: u64,
    severity: AlertSeverity,
}

struct SlotSignals {
    overwrite_ops: u32,
    delete_ops: u32,
    extension_mutated_ops: u32,
    ransom_note_detected: bool,
}

impl SlotSignals {
    fn alert_severity(&self) -> AlertSeverity {
        if self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0))
        {
            AlertSeverity::Definite
        } else {
            AlertSeverity::Suspected
        }
    }
}

fn evaluate_slot_write(
    slot: &mut SlotState,
    eval: SlotWriteEvaluation,
) -> Option<(SlotWriteTotals, SlotSignals)> {
    let totals = record_slot_write(slot, eval.event);
    if totals.ops < eval.min_ops
        || totals.total_raw_bytes < eval.min_bytes
        || totals.total_raw_bytes == 0
        || u128::from(totals.total_compressed_bytes).saturating_mul(PPM_SCALE)
            < u128::from(totals.total_raw_bytes).saturating_mul(eval.floor_ppm)
    {
        return None;
    }

    let signals = read_slot_signals(slot);
    let claim = AlertClaimRequest {
        now_ms: eval.now_ms,
        window_ms: eval.window_ms,
        severity: signals.alert_severity(),
    };
    if !try_claim_alert_window(slot, claim) {
        return None;
    }
    Some((totals, signals))
}

fn record_slot_write(slot: &mut SlotState, event: SlotWriteEvent) -> SlotWriteTotals {
    if event.mutation == WriteMutation::OverwriteOrDelete {
        slot.overwrite_ops = slot.overwrite_ops.saturating_add(1);
    }
    if event.extension == ExtensionMutation::RansomwareSuffix {
        slot.extension_mutated_ops = slot.extension_mutated_ops.saturating_add(1);
    }
    if event.ransom_note == RansomNoteMatch::Detected {
        slot.ransom_note_detected = true;
    }
    slot.burst_ops = slot.burst_ops.saturating_add(1);
    slot.raw_bytes = slot.raw_bytes.saturating_add(event.raw_bytes);
    slot.compressed_bytes = slot
        .compressed_bytes
        .saturating_add(event.clamped_compressed_bytes);
    SlotWriteTotals {
        ops: slot.burst_ops,
        total_raw_bytes: slot.raw_bytes,
        total_compressed_bytes: slot.compressed_bytes,
    }
}

fn read_slot_signals(slot: &SlotState) -> SlotSignals {
    SlotSignals {
        overwrite_ops: u32::try_from(slot.overwrite_ops).unwrap_or(u32::MAX),
        delete_ops: u32::try_from(slot.delete_ops).unwrap_or(u32::MAX),
        extension_mutated_ops: u32::try_from(slot.extension_mutated_ops).unwrap_or(u32::MAX),
        ransom_note_detected: slot.ransom_note_detected,
    }
}

fn try_claim_alert_window(slot: &mut SlotState, claim: AlertClaimRequest) -> bool {
    let is_definite = claim.severity == AlertSeverity::Definite;
    match slot.last_alert_ms {
        None => {
            slot.last_alert_ms = Some(claim.now_ms);
            slot.last_alert_definite = is_definite;
            true
        }
        Some(prev_alert) if claim.now_ms.saturating_sub(prev_alert) >= claim.window_ms => {
            slot.last_alert_ms = Some(claim.now_ms);
            slot.last_alert_definite = is_definite;
            true
        }
        Some(_) if is_definite && !slot.last_alert_definite => {
            slot.last_alert_definite = true;
            slot.last_alert_ms = Some(claim.now_ms);
            true
        }
        Some(_) => false,
    }
}
