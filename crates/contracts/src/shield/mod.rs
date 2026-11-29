#![forbid(unsafe_code)]
//! Zero-ms Ransomware Entropy Kill-Switch, Immutable WORM Snapshot contracts, and lock-free burst detector.

pub mod detector;
pub mod types;

pub use detector::*;
pub use types::*;
