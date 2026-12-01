//! Pre-compiled IAM JSON policy parser and strict Deny-wins evaluator.
//!
//! Shared across S3, Auth, and Table gateways so policy validation, glob compilation,
//! and Deny-wins semantics live in one contract-owned implementation with zero
//! per-request heap allocations.

mod matcher;
mod model;
mod parse;
#[cfg(test)]
mod tests;

pub use matcher::{GlobMatcher, Segment, Token};
pub use model::{CompiledIamPolicy, PolicyLimits, PolicyScope};
