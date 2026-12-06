//! Console registry permissions are the intersection of OIDC RBAC and native repository grants.
use crate::identity::Identity;
use serde::Serialize;
#[derive(Default, Serialize)]
pub struct Grants {
    pub any_access: bool,
    pub any_pull: bool,
    pub any_push: bool,
    pub catalog: bool,
    pub pull: bool,
    pub push: bool,
    pub delete: bool,
    pub pull_aliases: Vec<String>,
    pub push_aliases: Vec<String>,
}
/// Console-facing OCI registry port extending [`contracts::registry::Registry`] with
/// endpoint discovery and effective per-identity [`Grants`].
///
/// Implementations intersect OIDC RBAC roles with native repository grants to report
/// exact pull/push/delete/catalog capabilities for a verified [`Identity`].
pub trait Registry: contracts::registry::Registry {
    fn has_native_grants(&self) -> bool {
        true
    }
    fn endpoint(&self) -> &str;
    fn policy_revision(&self) -> &str;
    fn grants(&self, identity: &Identity, repository: Option<&str>) -> Grants;
}
