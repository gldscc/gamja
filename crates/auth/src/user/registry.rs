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
pub trait Registry: contracts::registry::Registry {
    fn endpoint(&self) -> &str;
    fn policy_revision(&self) -> &str;
    fn grants(&self, identity: &Identity, repository: Option<&str>) -> Grants;
}
