//! IAM Policy parser and strict Deny-wins evaluator backed by `contracts::iam_policy`.

use contracts::iam_policy::{CompiledIamPolicy, PolicyLimits, PolicyScope};

/// IAM Policy document supporting explicit `Deny`-wins evaluation across DynamoDB & Vector actions.
#[derive(Clone, Debug)]
pub struct IamPolicy(CompiledIamPolicy);

impl IamPolicy {
    pub fn from_json(json: &str) -> model::Result<Self> {
        CompiledIamPolicy::from_json(json, PolicyLimits::GENERAL, PolicyScope::Any).map(Self)
    }

    /// Strict IAM Deny-wins evaluation: any matching `Deny` rejects immediately; else requires >= 1 `Allow`.
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        self.0.allows(action, resource)
    }
}
