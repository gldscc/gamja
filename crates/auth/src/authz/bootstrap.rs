//! Idempotent declarative authz manifest parsing and `authz.bootstrap_file` seeding.

use super::{
    store::AuthzStore,
    types::{
        ActorAuthority, PolicyInput, UpsertNamespaceInput, UpsertResourcePolicyInput,
        UpsertRoleInput, ValidatedPolicyJson,
    },
};
pub use contracts::authz::{
    AuthzManifest, ManifestNamespace, ManifestPolicy, ManifestResourcePolicy, ManifestRole,
    PolicyDocInput,
};
use contracts::authz::{PolicyKind, validate_namespace};
use model::Result;
use serde::Serialize;
use std::path::Path;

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
        // A persisted match is not proof of validity under the current compiler.
        let policy =
            ValidatedPolicyJson::compile(pol.policy.into_json_string()?, PolicyKind::Managed)?;
        if let Some(existing) = store.get_policy(&pol.namespace, &pol.name)?
            && existing.description == pol.description
            && existing.policy_json == policy.as_json()
        {
            report.skipped_unchanged += 1;
            continue;
        }
        let (_, epoch) = store.upsert_policy_with_policy(
            actor,
            pol.namespace,
            pol.name,
            pol.description,
            PolicyInput::Validated(policy),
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
        let input = UpsertRoleInput {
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
        };
        if let Some(existing) = store.get_role(&input.namespace, &input.name)?
            && existing.description == input.description
            && existing.trust_policy_json == input.trust_policy_json
            && existing.inline_policy_json == input.inline_policy_json
            && existing.max_session_secs == input.max_session_secs
            && existing.allow_console_admin == input.allow_console_admin
            && existing.enabled == input.enabled
        {
            // Compare the same validated, deduplicated references that the store persists.
            let (attached_policies, permission_boundary) = store.validate_and_normalize_role_refs(
                actor,
                &input.namespace,
                &input.attached_policies,
                input.permission_boundary.as_deref(),
            )?;
            if existing.attached_policies == attached_policies
                && existing.permission_boundary == permission_boundary
            {
                report.skipped_unchanged += 1;
                continue;
            }
        }
        let (_, epoch) = store.upsert_role(actor, input)?;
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
