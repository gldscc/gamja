//! The shared TOML/CRD specification; no I/O or service clients.

mod codec;
mod graph;
mod resources;
mod secret;
mod table;
mod validate;

pub use codec::{MAX_SPEC_BYTES, SpecDigest, digest, json_schema, parse_toml, to_toml};
pub use resources::*;
pub use secret::*;
pub use table::*;
pub use validate::{MAX_RESOURCES, SpecError, SpecErrorKind, ValidatedStack, validate};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type LogicalName = String;
/// The containing field determines the required resource kind.
pub type LogicalRef = LogicalName;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ApiVersion {
    #[serde(rename = "stack.gamja.io/v1alpha1")]
    V1Alpha1,
}

/// One wire form for gamja.toml and the Kubernetes CRD spec.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub struct StackSpec<S: SecretReference = SecretRef> {
    pub api_version: ApiVersion,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_bucket: Option<String>,
    #[serde(default)]
    pub buckets: BTreeMap<LogicalName, BucketSpec>,
    #[serde(default)]
    pub tables: BTreeMap<LogicalName, TableSpec>,
    #[serde(default)]
    pub rdb: BTreeMap<LogicalName, RdbDatabaseSpec<S>>,
    #[serde(default)]
    pub kv: BTreeMap<LogicalName, KvClusterSpec>,
    #[serde(default)]
    pub queues: BTreeMap<LogicalName, QueueSpec>,
    #[serde(default)]
    pub functions: BTreeMap<LogicalName, FunctionSpec<S>>,
    #[serde(default)]
    pub triggers: BTreeMap<LogicalName, TriggerSpec>,
    #[serde(default)]
    pub iam: IamSpec,
    #[serde(default)]
    pub outputs: OutputsSpec<S>,
}

impl StackSpec {
    /// All occurrences of the shared IAM document type in the declarative form.
    fn policies_mut(&mut self) -> impl Iterator<Item = &mut PolicyDocument> {
        self.buckets
            .values_mut()
            .filter_map(|bucket| bucket.policy.as_mut())
            .chain(self.iam.policies.values_mut())
            .chain(
                self.iam
                    .roles
                    .values_mut()
                    .filter_map(|role| match &mut role.trust {
                        Trust::Document(policy) => Some(policy),
                        _ => None,
                    }),
            )
    }
}
