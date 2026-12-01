//! IAM policy limits, scope constraints, compiled model, and Deny-wins evaluation.

use super::matcher::GlobMatcher;
use serde::Deserialize;

/// Structural bounds enforced while parsing and compiling an IAM JSON policy document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    pub max_json_bytes: usize,
    pub max_statements: usize,
    pub max_sid_bytes: usize,
    pub max_actions: usize,
    pub max_action_bytes: usize,
    pub max_resources: usize,
    pub max_resource_bytes: usize,
}

impl PolicyLimits {
    /// Bounds enforced by `s3` identity policies.
    pub const S3: Self = Self {
        max_json_bytes: 64 * 1024,
        max_statements: 128,
        max_sid_bytes: 256,
        max_actions: 128,
        max_action_bytes: 128,
        max_resources: 128,
        max_resource_bytes: 4096,
    };

    /// Bounds enforced by `auth` external permission mapping policies.
    pub const AUTH: Self = Self {
        max_json_bytes: 16 * 1024,
        max_statements: 64,
        max_sid_bytes: 128,
        max_actions: 64,
        max_action_bytes: 128,
        max_resources: 64,
        max_resource_bytes: 2048,
    };

    /// Bounds enforced by general multi-service IAM policies (e.g. `gw-table`).
    pub const GENERAL: Self = Self {
        max_json_bytes: 64 * 1024,
        max_statements: 128,
        max_sid_bytes: 256,
        max_actions: 128,
        max_action_bytes: 128,
        max_resources: 128,
        max_resource_bytes: 4096,
    };

    /// Bounds enforced by STS session policies.
    pub const SESSION: Self = Self {
        max_json_bytes: 2048,
        max_statements: 32,
        max_sid_bytes: 128,
        max_actions: 32,
        max_action_bytes: 128,
        max_resources: 32,
        max_resource_bytes: 2048,
    };
}

/// Action and resource namespace constraints enforced during policy compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    /// Only S3 actions (`s3:*` or `*`) and S3 ARNs (`arn:aws:s3:::*` or `*`) are permitted.
    S3,
    /// Actions and ARNs scoped to S3, DynamoDB tables, GamjaVector, STS AssumeRole/GetCallerIdentity, or IAM roles.
    MultiService,
    /// Any non-empty action and resource patterns are permitted (e.g. DynamoDB / Vector).
    Any,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(super) enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
pub(super) struct CompiledStatement {
    pub(super) effect: Effect,
    pub(super) actions: Vec<GlobMatcher>,
    pub(super) resources: Vec<GlobMatcher>,
}

/// Pre-compiled IAM identity policy with explicit `Deny`-wins evaluation.
///
/// Conditions, principals, and negated fields (`NotAction`, `NotResource`, `NotPrincipal`)
/// are rejected at parse time via `#[serde(deny_unknown_fields)]`.
#[derive(Clone, Debug)]
pub struct CompiledIamPolicy {
    pub(super) statements: Vec<CompiledStatement>,
}

impl CompiledIamPolicy {
    /// Strict IAM Deny-wins evaluation: any matching `Deny` rejects immediately; else requires >= 1 `Allow`.
    /// Actions are matched ASCII case-insensitively without heap allocation; resources stay case-sensitive.
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        let mut allowed = false;
        for statement in &self.statements {
            if statement
                .actions
                .iter()
                .any(|matcher| matcher.matches::<true>(action))
                && statement
                    .resources
                    .iter()
                    .any(|matcher| matcher.matches::<false>(resource))
            {
                if statement.effect == Effect::Deny {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }

    /// True when the compiled policy contains at least one explicit `Deny` statement.
    pub fn has_deny(&self) -> bool {
        self.statements
            .iter()
            .any(|statement| statement.effect == Effect::Deny)
    }

    /// True only when the policy has no `Deny` statements and explicitly allows `s3:GetObject`
    /// across every object in `bucket` (never treating `?` wildcards as whole-bucket coverage).
    pub fn covers_s3_bucket_objects(&self, bucket: &str) -> bool {
        if self.has_deny() {
            return false;
        }
        self.statements.iter().any(|statement| {
            statement.effect == Effect::Allow
                && statement
                    .actions
                    .iter()
                    .any(|matcher| matcher.matches::<true>("s3:getobject"))
                && statement
                    .resources
                    .iter()
                    .any(|matcher| matcher.covers_s3_bucket_objects(bucket))
        })
    }
}
