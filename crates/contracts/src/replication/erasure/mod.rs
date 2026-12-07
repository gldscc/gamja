//! Tier 2 Erasure Coding contracts.

mod policy;
mod scheme;

pub use policy::{AutoSchemeResolution, ErasurePolicy, resolve_scheme};
pub use scheme::ErasureScheme;
