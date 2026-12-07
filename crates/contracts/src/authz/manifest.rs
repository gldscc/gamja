//! Declarative role-only IAM authorization manifest DTOs shared by `auth` bootstrap and `gamja authz apply`.

use super::parse_json_or_yaml;
use crate::{serde_defaults::default_true, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

fn default_root_ns() -> String {
    "root".to_owned()
}

fn default_session_secs() -> u64 {
    3_600
}

/// Policy document accepted either as an inline JSON object/map or a JSON string.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum PolicyDocInput {
    JsonString(String),
    Object(Value),
}

impl PolicyDocInput {
    /// Convert this policy document into its canonical JSON string representation.
    pub fn to_json_string(&self) -> Result<String> {
        match self {
            Self::JsonString(s) => Ok(s.clone()),
            Self::Object(val) => {
                if !val.is_object() {
                    return Err(Error::InvalidArgument(
                        "policy field must be a JSON string or IAM policy object".into(),
                    ));
                }
                serde_json::to_string(val).map_err(Error::backend)
            }
        }
    }

    /// Consume this policy document and return its canonical JSON string representation.
    pub fn into_json_string(self) -> Result<String> {
        match self {
            Self::JsonString(s) => Ok(s),
            Self::Object(val) => {
                if !val.is_object() {
                    return Err(Error::InvalidArgument(
                        "policy field must be a JSON string or IAM policy object".into(),
                    ));
                }
                serde_json::to_string(&val).map_err(Error::backend)
            }
        }
    }
}

/// Declarative namespace entry inside [`AuthzManifest`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestNamespace {
    pub namespace: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, alias = "boundary_policy_json")]
    pub boundary_policy: Option<PolicyDocInput>,
}

/// Declarative managed policy entry inside [`AuthzManifest`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPolicy {
    #[serde(default = "default_root_ns")]
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(alias = "policy_json", alias = "document")]
    pub policy: PolicyDocInput,
}

/// Declarative IAM role entry inside [`AuthzManifest`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestRole {
    #[serde(default = "default_root_ns")]
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(alias = "trust_policy_json")]
    pub trust_policy: PolicyDocInput,
    #[serde(default)]
    pub attached_policies: Vec<String>,
    #[serde(default, alias = "inline_policy_json")]
    pub inline_policy: Option<PolicyDocInput>,
    #[serde(default)]
    pub permission_boundary: Option<String>,
    #[serde(default = "default_session_secs")]
    pub max_session_secs: u64,
    #[serde(default)]
    pub allow_console_admin: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Declarative S3 bucket resource policy entry inside [`AuthzManifest`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestResourcePolicy {
    pub bucket: String,
    #[serde(default = "default_root_ns")]
    pub authoring_namespace: String,
    #[serde(alias = "policy_json", alias = "document")]
    pub policy: PolicyDocInput,
}

/// Declarative authz bundle for `authz.bootstrap_file` and `gamja authz apply`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzManifest {
    #[serde(default)]
    pub namespaces: Vec<ManifestNamespace>,
    #[serde(default)]
    pub policies: Vec<ManifestPolicy>,
    #[serde(default)]
    pub roles: Vec<ManifestRole>,
    #[serde(default)]
    pub resource_policies: Vec<ManifestResourcePolicy>,
}

impl AuthzManifest {
    /// Parse a JSON or YAML declarative authz manifest.
    pub fn parse(raw: &str) -> Result<Self> {
        let value = parse_json_or_yaml(raw)?;
        serde_json::from_value(value).map_err(|e| {
            Error::InvalidArgument(format!("invalid authz manifest schema: {e}").into())
        })
    }

    /// Read and parse a bounded declarative authz manifest file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        Self::parse(&raw)
    }
}
