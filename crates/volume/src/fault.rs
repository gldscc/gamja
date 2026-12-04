//! Error policy for Store writes and Store-backed background work.
//!
//! This module is the single authority for two decisions that callers used to
//! make with their own `matches!` over [`Error`] variants:
//!
//! * [`must_fence`]: whether a failed write leaves its owner (Store, approval
//!   journal, overlay WAL) in a state it may no longer serve from without a
//!   reopen and replay. The answer depends on how far the write progressed,
//!   expressed as a [`WritePhase`].
//! * [`retry_class`]: whether a failed Store call may succeed later without
//!   changing the request, and why.

use crate::{Error, journal::approval::ApprovalJournal};
use model::ErrorKind;

/// How far a failed write may have progressed toward durable media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePhase {
    /// No durable side effect was attempted. Every failure is a definite
    /// rejection except [`Error::OutcomeUnknown`], which by definition means
    /// the owner cannot tell what happened.
    Admission,
    /// Bytes may have reached durable media, but nothing a reader or recovery
    /// would trust has been published yet (uncommitted tree pages, journal
    /// payloads without a proof, a WAL frame whose sync did not return).
    /// Definite rejections are only produced before the first byte is written;
    /// an I/O, integrity or opaque failure may have left a partial durable
    /// write behind.
    Staged,
    /// A durable publication (journal proof, committed root, synced WAL frame)
    /// may already be visible or replayed on restart. Any failure leaves the
    /// owner's in-memory view disagreeing with what recovery would rebuild.
    Published,
}

/// Whether a write that failed with `error` during `phase` must fence its owner.
///
/// Fail-closed: once bytes may have reached durable media, I/O, integrity,
/// indeterminate and opaque failures fence; once a publication may be visible,
/// every failure fences. Before any durable side effect only an indeterminate
/// outcome fences, so definite rejections (`InvalidArgument`, `Conflict`,
/// `ResourceExhausted`, `NotFound`, `Unauthorized`) and failures that changed
/// nothing never take the owner out of service.
pub const fn must_fence(error: &Error, phase: WritePhase) -> bool {
    match error.kind() {
        ErrorKind::OutcomeUnknown => true,
        ErrorKind::Io | ErrorKind::Corruption | ErrorKind::Backend => {
            !matches!(phase, WritePhase::Admission)
        }
        ErrorKind::Unauthorized
        | ErrorKind::InvalidArgument
        | ErrorKind::NotFound
        | ErrorKind::Conflict
        | ErrorKind::ResourceExhausted => matches!(phase, WritePhase::Published),
    }
}

/// Why a failed Store call may succeed later without changing the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryClass {
    /// Capacity or backpressure (`ResourceExhausted`) that clears as admission,
    /// checkpoints or collection make progress.
    Backpressure,
    /// The Store could not say whether the call took effect (`OutcomeUnknown`),
    /// typically because it is fenced; it serves again after a reopen.
    Indeterminate,
    /// The device failed the call (`Io`). The Store fences itself when the
    /// failure may have reached durable state.
    DeviceFault,
    /// Retrying the same request cannot succeed: a rejection of the request,
    /// a state conflict, corruption, an opaque failure, or a capacity limit
    /// that no amount of progress lifts.
    Permanent,
}

impl RetryClass {
    /// Whether retrying the identical call later may succeed.
    pub const fn is_transient(self) -> bool {
        !matches!(self, Self::Permanent)
    }
}

/// Classify a failed Store call for retry; the single transient-error authority.
pub fn retry_class(error: &Error) -> RetryClass {
    match error.kind() {
        ErrorKind::ResourceExhausted if ApprovalJournal::is_checkpoint_unfit(error) => {
            RetryClass::Permanent
        }
        ErrorKind::ResourceExhausted => RetryClass::Backpressure,
        ErrorKind::OutcomeUnknown => RetryClass::Indeterminate,
        ErrorKind::Io => RetryClass::DeviceFault,
        ErrorKind::Unauthorized
        | ErrorKind::InvalidArgument
        | ErrorKind::NotFound
        | ErrorKind::Conflict
        | ErrorKind::Corruption
        | ErrorKind::Backend => RetryClass::Permanent,
    }
}

/// Shorthand for `retry_class(error).is_transient()`.
pub fn is_transient(error: &Error) -> bool {
    retry_class(error).is_transient()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    fn every_kind() -> [Error; 9] {
        [
            Error::InvalidArgument("invalid".into()),
            Error::NotFound,
            Error::Conflict("conflict".into()),
            Error::Corruption("corrupt".into()),
            Error::ResourceExhausted("exhausted".into()),
            Error::OutcomeUnknown("unknown".into()),
            Error::Io(io::Error::other("io")),
            Error::backend_message("backend"),
            Error::Unauthorized,
        ]
    }

    #[test]
    fn every_kind_is_covered_by_the_fixture() {
        let kinds: Vec<_> = every_kind().iter().map(Error::kind).collect();
        assert_eq!(kinds, ErrorKind::ALL.to_vec());
    }

    #[test]
    fn admission_fences_only_an_indeterminate_outcome() {
        for error in every_kind() {
            assert_eq!(
                must_fence(&error, WritePhase::Admission),
                error.kind() == ErrorKind::OutcomeUnknown,
                "{error}"
            );
        }
    }

    #[test]
    fn staged_fences_failures_that_may_leave_partial_durable_bytes() {
        for error in every_kind() {
            let fences = matches!(
                error.kind(),
                ErrorKind::OutcomeUnknown
                    | ErrorKind::Io
                    | ErrorKind::Corruption
                    | ErrorKind::Backend
            );
            assert_eq!(must_fence(&error, WritePhase::Staged), fences, "{error}");
        }
    }

    #[test]
    fn published_fences_every_failure() {
        for error in every_kind() {
            assert!(must_fence(&error, WritePhase::Published), "{error}");
        }
    }

    #[test]
    fn fencing_is_monotonic_in_phase() {
        for error in every_kind() {
            let admission = must_fence(&error, WritePhase::Admission);
            let staged = must_fence(&error, WritePhase::Staged);
            let published = must_fence(&error, WritePhase::Published);
            assert!(!admission || staged, "{error}");
            assert!(!staged || published, "{error}");
        }
    }

    #[test]
    fn retry_classes_follow_the_error_kind() {
        for error in every_kind() {
            let expected = match error.kind() {
                ErrorKind::ResourceExhausted => RetryClass::Backpressure,
                ErrorKind::OutcomeUnknown => RetryClass::Indeterminate,
                ErrorKind::Io => RetryClass::DeviceFault,
                _ => RetryClass::Permanent,
            };
            assert_eq!(retry_class(&error), expected, "{error}");
            assert_eq!(is_transient(&error), expected != RetryClass::Permanent);
        }
        assert_eq!(
            retry_class(&Error::segment_reserve_exhausted()),
            RetryClass::Backpressure
        );
    }

    #[test]
    fn an_approval_that_never_fits_a_checkpoint_is_not_transient() {
        let unfit = Error::ResourceExhausted(ApprovalJournal::CHECKPOINT_UNFIT.into());
        assert_eq!(retry_class(&unfit), RetryClass::Permanent);
        assert!(!is_transient(&unfit));
        // The sentinel is kind-scoped: the same text under another kind keeps that kind's class.
        let unknown = Error::OutcomeUnknown(ApprovalJournal::CHECKPOINT_UNFIT.into());
        assert_eq!(retry_class(&unknown), RetryClass::Indeterminate);
    }

    #[test]
    fn a_request_whose_approval_never_fits_is_a_permanent_rejection() {
        for what in [
            "Files",
            "Block",
            "S3",
            "stripe manifest",
            "stripe manifest delete",
        ] {
            let unfit = ApprovalJournal::request_unfit(what);
            assert_eq!(unfit.kind(), ErrorKind::InvalidArgument);
            assert_eq!(retry_class(&unfit), RetryClass::Permanent);
            assert!(!must_fence(&unfit, WritePhase::Admission));
            let expected = format!("{what} approval does not fit a checkpoint");
            assert_eq!(unfit.message(), Some(expected.as_str()));
        }
    }
}
