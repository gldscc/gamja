//! Idempotent declarative authz manifest parsing and `authz.bootstrap_file` seeding.

use super::{
    store::AuthzStore,
    types::{
        ActorAuthority, DEFAULT_SESSION_SECS, UpsertNamespaceInput, UpsertPolicyInput,
        UpsertResourcePolicyInput, UpsertRoleInput,
    },
    yaml::parse_json_or_yaml,
};
use contracts::{
    authz::{PolicyKind, validate_namespace},
    validation::MAX_CONFIG_BYTES,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Policy document accepted either as an inline JSON object/map or a JSON string.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum PolicyDocInput {
    JsonString(String),
    Object(Value),
}

impl PolicyDocInput {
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

/// Summary returned by [`apply_manifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootstrapReport {
    pub namespaces_applied: usize,
    pub policies_applied: usize,
    pub roles_applied: usize,
    pub resource_policies_applied: usize,
    pub skipped_unchanged: usize,
    pub epoch: u64,
}

fn default_root_ns() -> String {
    "root".to_owned()
}

const fn default_session_secs() -> u64 {
    DEFAULT_SESSION_SECS
}

const fn default_true() -> bool {
    true
}

impl AuthzManifest {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = parse_json_or_yaml(raw)?;
        serde_json::from_value(value).map_err(|e| {
            Error::InvalidArgument(format!("invalid authz manifest schema: {e}").into())
        })
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        Self::parse(&raw)
    }
}

/// Idempotently seed [`AuthzStore`] from `path` (JSON or YAML).
pub fn bootstrap_from_file(store: &AuthzStore, path: &Path) -> Result<BootstrapReport> {
    let manifest = AuthzManifest::from_file(path)?;
    apply_manifest(store, &ActorAuthority::root(), manifest)
}

/// Idempotently apply an [`AuthzManifest`] to [`AuthzStore`], skipping unchanged entities.
pub fn apply_manifest(
    store: &AuthzStore,
    actor: &ActorAuthority,
    manifest: AuthzManifest,
) -> Result<BootstrapReport> {
    let mut report = BootstrapReport {
        namespaces_applied: 0,
        policies_applied: 0,
        roles_applied: 0,
        resource_policies_applied: 0,
        skipped_unchanged: 0,
        epoch: store.epoch()?,
    };

    let mut ensured_ns = std::collections::BTreeSet::new();
    for ns in manifest.namespaces {
        validate_namespace(&ns.namespace)?;
        ensured_ns.insert(ns.namespace.clone());
        let boundary_json = ns
            .boundary_policy
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        if let Some(existing) = store.get_namespace(&ns.namespace)?
            && existing.display_name == ns.display_name
            && existing.description == ns.description
            && existing.boundary_policy_json == boundary_json
        {
            report.skipped_unchanged += 1;
            continue;
        }
        let (_, epoch) = store.upsert_namespace(
            actor,
            UpsertNamespaceInput {
                namespace: ns.namespace,
                display_name: ns.display_name,
                description: ns.description,
                boundary_policy_json: boundary_json,
            },
        )?;
        report.namespaces_applied += 1;
        report.epoch = epoch;
    }

    // Auto-create referenced namespaces (such as `root`) if not yet present and caller is root.
    if actor.is_root_admin {
        let mut referenced = std::collections::BTreeSet::new();
        for p in &manifest.policies {
            referenced.insert(p.namespace.as_str());
        }
        for r in &manifest.roles {
            referenced.insert(r.namespace.as_str());
        }
        for rp in &manifest.resource_policies {
            referenced.insert(rp.authoring_namespace.as_str());
        }
        for ns_name in referenced {
            if !ensured_ns.contains(ns_name) && store.get_namespace(ns_name)?.is_none() {
                let (_, epoch) = store.upsert_namespace(
                    actor,
                    UpsertNamespaceInput {
                        namespace: ns_name.to_owned(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )?;
                report.namespaces_applied += 1;
                report.epoch = epoch;
            }
            ensured_ns.insert(ns_name.to_owned());
        }
    }

    for pol in manifest.policies {
        let policy_json = pol.policy.into_json_string()?;
        contracts::authz::compile_policy(&policy_json, PolicyKind::Managed)?;
        if let Some(existing) = store.get_policy(&pol.namespace, &pol.name)?
            && existing.description == pol.description
            && existing.policy_json == policy_json
        {
            report.skipped_unchanged += 1;
            continue;
        }
        let (_, epoch) = store.upsert_policy(
            actor,
            UpsertPolicyInput {
                namespace: pol.namespace,
                name: pol.name,
                description: pol.description,
                policy_json,
            },
        )?;
        report.policies_applied += 1;
        report.epoch = epoch;
    }

    for role in manifest.roles {
        let trust_policy_json = role.trust_policy.into_json_string()?;
        let inline_policy_json = role
            .inline_policy
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        if let Some(existing) = store.get_role(&role.namespace, &role.name)?
            && existing.description == role.description
            && existing.trust_policy_json == trust_policy_json
            && existing.attached_policies == role.attached_policies
            && existing.inline_policy_json == inline_policy_json
            && existing.permission_boundary == role.permission_boundary
            && existing.max_session_secs == role.max_session_secs
            && existing.allow_console_admin == role.allow_console_admin
            && existing.enabled == role.enabled
        {
            report.skipped_unchanged += 1;
            continue;
        }
        let (_, epoch) = store.upsert_role(
            actor,
            UpsertRoleInput {
                namespace: role.namespace,
                name: role.name,
                description: role.description,
                trust_policy_json,
                attached_policies: role.attached_policies,
                inline_policy_json,
                permission_boundary: role.permission_boundary,
                max_session_secs: role.max_session_secs,
                allow_console_admin: role.allow_console_admin,
                enabled: role.enabled,
            },
        )?;
        report.roles_applied += 1;
        report.epoch = epoch;
    }

    for rp in manifest.resource_policies {
        let policy_json = rp.policy.into_json_string()?;
        if let Some(existing) = store.get_resource_policy(&rp.bucket)?
            && existing.authoring_namespace == rp.authoring_namespace
            && existing.policy_json == policy_json
        {
            report.skipped_unchanged += 1;
            continue;
        }
        let (_, epoch) = store.put_resource_policy(
            actor,
            UpsertResourcePolicyInput {
                bucket: rp.bucket,
                authoring_namespace: rp.authoring_namespace,
                policy_json,
            },
        )?;
        report.resource_policies_applied += 1;
        report.epoch = epoch;
    }

    Ok(report)
}
