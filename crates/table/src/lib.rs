//! Embedded DynamoDB-compatible distributed Table + Vector storage engine.
//!
//! Built atop `volume::Store` COW B+Trees and `crates/vector` disk-native SIMD IVF segments.

#![forbid(unsafe_code)]

pub mod engine;
pub mod expr;
pub mod keys;
pub mod workers;

#[cfg(test)]
mod tests;
