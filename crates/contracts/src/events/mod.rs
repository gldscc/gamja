//! Canonical CloudEvents 1.0 audit and control-plane event envelope (`unsafe_code` forbidden).

mod types;
mod validate;

pub use crate::secret::mask_secret;
pub use types::{
    CLOUD_EVENT_SPEC_VERSION, CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord,
    HookDeliveryStatus, HookDlqEntry, HookEventFilter, HookTargetPreset, HookUpsertRequest,
    MAX_EVENT_DATA_BYTES, MAX_EVENT_FIELD_BYTES, MAX_HOOK_DEDUP_WINDOW_SECS,
    MAX_HOOK_FILTER_PATTERNS, MAX_OUTBOX_REPLAY_LIMIT, OutboxEventRecord, OutboxReplayRequest,
    data_plane_events,
};
pub use validate::{validate_hook_url, validate_hook_url_with_loopback};

#[cfg(test)]
mod tests;
