//! Embedded DynamoDB-compatible distributed Table + Vector storage engine.
//!
//! Built atop `volume::Store` COW B+Trees and `crates/vector` SPFresh online LIRE posting lists.

#![forbid(unsafe_code)]

pub mod auto_rag;
pub mod engine;
pub mod expr;
pub mod keys;
pub(crate) mod keys_hybrid;
pub mod workers;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_auto_rag;
#[cfg(test)]
mod tests_branch;
#[cfg(test)]
mod tests_hybrid;
