//! Canonical CloudEvents 1.0 audit and control-plane event envelope (`unsafe_code` forbidden).

mod types;
mod validate;

pub use crate::secret::mask_secret;
pub use types::{
    ADMIN_RESERVED_SUBJECT_PREFIXES, CLOUD_EVENT_SPEC_VERSION, CloudEvent, EventSeverity,
    HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry, HookEventFilter,
    HookTargetPreset, HookUpsertRequest, MAX_EVENT_DATA_BYTES, MAX_EVENT_FIELD_BYTES,
    MAX_HOOK_DEDUP_WINDOW_SECS, MAX_HOOK_FILTER_PATTERNS, MAX_OUTBOX_REPLAY_LIMIT,
    OutboxEventRecord, OutboxReplayRequest, USER_ALLOWED_EVENT_PREFIXES, USER_HOOK_ID_PREFIX,
    data_plane_events, is_user_scoped_hook_id, scope_user_hook_id, user_hook_prefix,
};
pub use validate::{
    is_user_allowed_event_type, validate_hook_scope_binding, validate_hook_url,
    validate_hook_url_with_loopback, validate_tenant_scoped_filter,
    validate_tenant_subject_pattern,
};

#[cfg(test)]
mod tests;
