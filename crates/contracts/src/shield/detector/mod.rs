#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware burst detector consuming existing FastCDC/Zstd ratios.

mod signatures;
mod slots;
#[cfg(test)]
mod tests;

pub use signatures::{
    COMPRESS_SAMPLE_BYTES, PRECOMPRESSED_EXTENSIONS, estimate_compressed_bytes,
    is_precompressed_format, is_ransom_note_key, is_ransomware_extension,
};

use super::types::{RansomwareAlertPayload, ShieldPolicy};
use arc_swap::ArcSwap;
use model::Result;
use parking_lot::Mutex;
use signatures::{PPM_SCALE, ratio_to_ppm};
use slots::{AtomicSlot, SLOT_TABLE_LEN, hash_principal_bucket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// Wait-free / lock-free fixed-size sliding-window burst detector.
///
/// Consumes `(raw_bytes, compressed_bytes)` already produced by the FastCDC/Zstd pipeline
/// with zero heap allocations and zero mutexes on the normal write path.
pub struct ShieldDetector {
    slots: Box<[AtomicSlot; SLOT_TABLE_LEN]>,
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
        let slots = slots::try_alloc_slot_table()?;
        Ok(Self::from_parts(slots, policy))
    }

    /// Create a detector using [`ShieldPolicy::default()`].
    pub fn with_defaults() -> Self {
        let policy = ShieldPolicy::default();
        let slots = slots::alloc_slot_table_infallible();
        Self::from_parts(slots, policy)
    }

    fn from_parts(slots: Box<[AtomicSlot; SLOT_TABLE_LEN]>, policy: ShieldPolicy) -> Self {
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        let has_exemptions =
            !policy.exempt_principals.is_empty() || !policy.exempt_buckets.is_empty();
        Self {
            slots,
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

    /// Number of active `(principal, bucket)` sliding-window slots currently claimed.
    pub fn active_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.tag.load(Ordering::Relaxed) != 0)
            .count()
    }

    /// Record an object deletion in the `(principal, bucket)` sliding window.
    ///
    /// Performs zero heap allocations and zero mutex acquisitions on normal paths.
    pub fn record_delete(&self, principal: &str, bucket: &str, _key: &str, now_ms: u64) {
        if !self.enabled.load(Ordering::Relaxed) || self.is_exempt(principal, bucket) {
            return;
        }
        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let tag = hash_principal_bucket(principal, bucket);
        let Some(slot) = slots::locate_or_claim_slot(&self.slots, tag, now_ms, window_ms) else {
            return;
        };
        slots::roll_window_if_expired(slot, now_ms, window_ms);
        slot.delete_ops.fetch_add(1, Ordering::Relaxed);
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
        let event = SlotWriteEvent {
            raw_bytes: obs.raw_bytes,
            clamped_compressed_bytes: clamped_compressed,
            mutation: WriteMutation::from_overwrite_or_delete(obs.is_overwrite_or_delete),
            extension: ExtensionMutation::from_matched(is_ext_mutated),
            ransom_note: RansomNoteMatch::from_matched(is_ransom_note),
        };
        let slot = self.select_write_slot(SlotLookupRequest {
            principal: obs.principal,
            bucket: obs.bucket,
            now_ms: obs.now_ms,
            window_ms,
            mode: event.lookup_mode(),
        })?;
        let totals = record_slot_write(slot, event);

        let min_ops = self.min_burst_ops.load(Ordering::Relaxed);
        let min_bytes = self.min_burst_bytes.load(Ordering::Relaxed);
        if totals.ops < min_ops
            || totals.total_raw_bytes < min_bytes
            || totals.total_raw_bytes == 0
            || u128::from(totals.total_compressed_bytes).saturating_mul(PPM_SCALE)
                < u128::from(totals.total_raw_bytes).saturating_mul(floor_ppm)
        {
            return None;
        }

        let signals = read_slot_signals(slot);
        let claim = AlertClaimRequest {
            now_ms: obs.now_ms,
            window_ms,
            severity: signals.alert_severity(),
        };
        if !try_claim_alert_window(slot, claim) {
            return None;
        }

        self.suspected_alerts_total.fetch_add(1, Ordering::Relaxed);
        Some(self.build_alert_payload(&obs, totals, signals))
    }

    fn select_write_slot(&self, req: SlotLookupRequest<'_>) -> Option<&AtomicSlot> {
        let tag = hash_principal_bucket(req.principal, req.bucket);
        match req.mode {
            SlotLookupMode::RequirePriorDestructiveActivity => {
                let slot = slots::find_active_slot(&self.slots, tag, req.now_ms, req.window_ms)?;
                if slot.delete_ops.load(Ordering::Relaxed) == 0
                    && slot.overwrite_ops.load(Ordering::Relaxed) == 0
                {
                    return None;
                }
                Some(slot)
            }
            SlotLookupMode::LocateOrClaim => {
                let slot =
                    slots::locate_or_claim_slot(&self.slots, tag, req.now_ms, req.window_ms)?;
                slots::roll_window_if_expired(slot, req.now_ms, req.window_ms);
                Some(slot)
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
struct SlotLookupRequest<'a> {
    principal: &'a str,
    bucket: &'a str,
    now_ms: u64,
    window_ms: u64,
    mode: SlotLookupMode,
}

/// Classified write event recorded atomically into a sliding-window [`AtomicSlot`].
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

fn record_slot_write(slot: &AtomicSlot, event: SlotWriteEvent) -> SlotWriteTotals {
    if event.mutation == WriteMutation::OverwriteOrDelete {
        slot.overwrite_ops.fetch_add(1, Ordering::Relaxed);
    }
    if event.extension == ExtensionMutation::RansomwareSuffix {
        slot.extension_mutated_ops.fetch_add(1, Ordering::Relaxed);
    }
    if event.ransom_note == RansomNoteMatch::Detected {
        slot.ransom_note_detected.store(true, Ordering::Relaxed);
    }
    let ops = slot
        .burst_ops
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let total_raw_bytes = slot
        .raw_bytes
        .fetch_add(event.raw_bytes, Ordering::Relaxed)
        .saturating_add(event.raw_bytes);
    let total_compressed_bytes = slot
        .compressed_bytes
        .fetch_add(event.clamped_compressed_bytes, Ordering::Relaxed)
        .saturating_add(event.clamped_compressed_bytes);
    SlotWriteTotals {
        ops,
        total_raw_bytes,
        total_compressed_bytes,
    }
}

fn read_slot_signals(slot: &AtomicSlot) -> SlotSignals {
    SlotSignals {
        overwrite_ops: u32::try_from(slot.overwrite_ops.load(Ordering::Relaxed))
            .unwrap_or(u32::MAX),
        delete_ops: u32::try_from(slot.delete_ops.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
        extension_mutated_ops: u32::try_from(slot.extension_mutated_ops.load(Ordering::Relaxed))
            .unwrap_or(u32::MAX),
        ransom_note_detected: slot.ransom_note_detected.load(Ordering::Relaxed),
    }
}

fn try_claim_alert_window(slot: &AtomicSlot, claim: AlertClaimRequest) -> bool {
    let is_definite = claim.severity == AlertSeverity::Definite;
    let prev_alert = slot.last_alert_ms.load(Ordering::Relaxed);
    if prev_alert == 0 || claim.now_ms.saturating_sub(prev_alert) >= claim.window_ms {
        if slot
            .last_alert_ms
            .compare_exchange(
                prev_alert,
                claim.now_ms,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return false;
        }
        slot.last_alert_definite
            .store(is_definite, Ordering::Release);
        true
    } else if is_definite && !slot.last_alert_definite.load(Ordering::Acquire) {
        if slot
            .last_alert_definite
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        slot.last_alert_ms.store(claim.now_ms, Ordering::Release);
        true
    } else {
        false
    }
}
