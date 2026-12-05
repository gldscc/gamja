//! Permission-scoped Viewer Range introspection and draft RBAC policy simulation.

mod eval;
mod parse;

use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    rbac,
    scim::ScimEnrichment,
};
use eval::{collect_viewer_roles, compute_access_level};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize)]
pub struct EffectiveRule {
    pub resource: String,
    pub action: String,
    pub object: String,
    pub effect: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TargetScope {
    pub id: String,
    pub name: String,
    pub access: String,
    pub read_only: bool,
    pub allow_patterns: Vec<String>,
    pub deny_patterns: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BucketRange {
    pub accessible: bool,
    pub can_create: bool,
    pub can_write: bool,
    pub can_delete: bool,
    pub count: usize,
    pub targets: Vec<TargetScope>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileShareRange {
    pub accessible: bool,
    pub can_create: bool,
    pub can_write: bool,
    pub can_delete: bool,
    pub webdav: bool,
    pub count: usize,
    pub targets: Vec<TargetScope>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryRange {
    pub configured: bool,
    pub accessible: bool,
    pub can_catalog: bool,
    pub can_pull: bool,
    pub can_push: bool,
    pub can_delete: bool,
    pub patterns: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SpacesRange {
    pub buckets: BucketRange,
    pub files: FileShareRange,
    pub registry: RegistryRange,
}

#[derive(Clone, Debug, Serialize)]
pub struct ViewerRange {
    pub access_level: String,
    pub provider: String,
    pub issuer: Option<String>,
    pub subject: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub scim_managed: bool,
    pub scim_active: Option<bool>,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub permissions_revision: Option<String>,
    pub admin_console: bool,
    pub spaces: SpacesRange,
    pub effective_rules: Vec<EffectiveRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulateRequest {
    pub subject: String,
    #[serde(default)]
    pub provider: IdentityProvider,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub scim_user_id: Option<String>,
    #[serde(default)]
    pub draft_settings: Option<rbac::Settings>,
}

impl Authority {
    pub(crate) fn compute_viewer_range(
        &self,
        access: &crate::user::Access,
        identity: Option<&Identity>,
        scim: Option<&ScimEnrichment>,
    ) -> ViewerRange {
        let buckets = self.compute_bucket_range(access);
        let files = self.compute_file_share_range(access);
        let registry = self.compute_registry_range(access, identity);
        let effective_rules = access
            .rbac
            .as_ref()
            .map_or_else(Vec::new, |p| p.effective_rules());
        let access_level = compute_access_level(access, &buckets, &files, &registry);
        let roles = collect_viewer_roles(access);

        ViewerRange {
            access_level: access_level.into(),
            provider: identity
                .map(|i| i.provider.as_str())
                .unwrap_or("local")
                .into(),
            issuer: identity.map(|i| i.issuer.clone()),
            subject: access.principal.clone(),
            display_name: scim
                .and_then(|s| s.display_name.clone())
                .or_else(|| identity.and_then(|i| i.display_name.clone())),
            email: scim
                .and_then(|s| s.email.clone())
                .or_else(|| identity.and_then(|i| i.email.clone())),
            scim_managed: scim.is_some(),
            scim_active: scim.map(|s| s.active),
            roles,
            groups: identity.map(|i| i.groups.clone()).unwrap_or_default(),
            permissions_revision: access.revision.clone(),
            admin_console: access.is_admin,
            spaces: SpacesRange {
                buckets,
                files,
                registry,
            },
            effective_rules,
        }
    }
}
