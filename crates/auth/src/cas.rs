#![forbid(unsafe_code)]
//! Generic optimistic compare-and-swap retry combinators for auth `StateStore` mutations.

use crate::Authority;
use contracts::{StateMutation, StateStore};
use model::{Error, Result};
use std::future::Future;

/// Bounded retry limit for optimistic `StateStore` CAS mutations.
pub(crate) const DEFAULT_CAS_RETRIES: usize = 8;

/// Outcome of one optimistic CAS preparation step.
pub(crate) enum CasStep<T> {
    /// Apply conditional state mutations and return `output` on commit.
    Apply {
        changes: Vec<StateMutation>,
        output: T,
    },
    /// No mutation is needed; finish immediately with `output`.
    Done(T),
}

/// Retry a synchronous optimistic CAS mutation against `store` until commit or contention limit.
pub(crate) fn cas_mutate<T, F>(
    store: &dyn StateStore,
    max_retries: usize,
    exhausted_context: &'static str,
    mut build: F,
) -> Result<T>
where
    F: FnMut() -> Result<CasStep<T>>,
{
    for _ in 0..max_retries.max(1) {
        match build()? {
            CasStep::Done(output) => return Ok(output),
            CasStep::Apply { changes, output } => match store.apply(&changes) {
                Ok(()) => return Ok(output),
                Err(Error::Conflict(_)) => continue,
                Err(err) => return Err(err),
            },
        }
    }
    Err(Error::ResourceExhausted(exhausted_context.into()))
}

/// Retry an asynchronous optimistic CAS mutation against `authority` until commit or contention limit.
pub(crate) async fn cas_mutate_authority<T, F, Fut>(
    authority: &Authority,
    max_retries: usize,
    exhausted_context: &'static str,
    mut build: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<CasStep<T>>>,
{
    for _ in 0..max_retries.max(1) {
        match build().await? {
            CasStep::Done(output) => return Ok(output),
            CasStep::Apply { changes, output } => match authority.apply(changes).await {
                Ok(()) => return Ok(output),
                Err(Error::Conflict(_)) => continue,
                Err(err) => return Err(err),
            },
        }
    }
    Err(Error::ResourceExhausted(exhausted_context.into()))
}
