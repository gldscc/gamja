//! Hard Rust-enforced 3-Tier Policy Gate & Tool Registry for Autopilot.

mod gate;
mod registry;
#[cfg(test)]
mod tests;
mod tier1;
mod tier2;

pub(crate) use gate::normalize_name;
pub use gate::{PolicyDecision, PolicyGate};
pub use registry::{FunctionSchema, ToolDefinition, ToolRegistry};
pub use tier1::{
    ActionTier, DEFAULT_WORM_RETAIN_SECS, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS,
    MIN_SCRUB_IOPS, Tier0Tool, Tier1Action,
};
pub use tier2::{ApprovalCardStatus, HumanApprovalCard, Tier2Action};
