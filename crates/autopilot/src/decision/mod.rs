//! Plane 1: Event-Driven Pure-Rust Native Decision AI (`0` steady-state LLM overhead).

mod builtin;
pub mod engine;
pub mod features;
pub mod rules;
mod verify;

pub use engine::{
    CoalescedDecisionOutcome, DecisionEngine, DecisionEvalResult, DecisionPrescription,
    PrescriptionStatus, VerificationCheck, VerificationOutcome,
};
pub use features::ClusterFeatureVector;
pub use rules::{
    CompareOp, DecisionRule, FeatureMetric, RuleActionSpec, RuleCondition, RuleSet, Tier1Template,
    Tier2Template,
};
pub use verify::verify_post_action_snapshot;
