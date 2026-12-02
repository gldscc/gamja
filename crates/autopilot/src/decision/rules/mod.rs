//! Reloadable declarative JSON decision rules with bounds validation for Plane 1 Decision AI.

mod catalog;
mod eval;

pub use catalog::{DecisionRule, RuleActionSpec, RuleSet, Tier2Template};
pub use eval::{CompareOp, FeatureMetric, RuleCondition};
