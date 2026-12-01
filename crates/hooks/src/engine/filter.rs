//! Event filter matching and wildcard glob re-export for hook routing.

use contracts::events::{CloudEvent, HookEventFilter};

/// Glob wildcard matching (`*` matches zero or more characters) with zero heap allocations.
pub use model::pattern::glob_star_match as wildcard_match;

/// Evaluate whether `event` matches `filter` (`min_severity`, `event_types`, `subjects`).
pub(super) fn matches_event_filter(filter: &HookEventFilter, event: &CloudEvent) -> bool {
    if event.severity < filter.min_severity {
        return false;
    }
    if !filter.event_types.is_empty()
        && !filter
            .event_types
            .iter()
            .any(|pat| wildcard_match(pat, &event.event_type))
    {
        return false;
    }
    if !filter.subjects.is_empty()
        && !filter
            .subjects
            .iter()
            .any(|pat| wildcard_match(pat, &event.subject))
    {
        return false;
    }
    true
}
