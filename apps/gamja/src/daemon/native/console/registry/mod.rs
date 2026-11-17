//! Weak registry metadata binding; never retains Gateway/Authority in a reference cycle.
use auth::{identity::Identity, user::registry::Grants};
use contracts::registry::{Image, Manifest, Page, Registry};
use model::{Error, Result};
use std::sync::{Arc, OnceLock};
pub(crate) struct Native {
    gateway: OnceLock<::registry::console::Console>,
    roles: Vec<super::super::config::RegistryRole>,
    endpoint: String,
    revision: String,
}
impl Native {
    fn handle(&self) -> Result<&::registry::console::Console> {
        self.gateway.get().ok_or(Error::NotFound)
    }
    pub fn new(config: &super::super::config::Registry) -> Result<Arc<Self>> {
        let roles = config.roles.clone();
        let bytes = serde_json::to_vec(&roles).map_err(|e| Error::Backend(Box::new(e)))?;
        let revision = super::super::control::hex(&model::ChunkId::from_bytes(&bytes).0);
        Ok(Arc::new(Self {
            gateway: OnceLock::new(),
            roles,
            endpoint: config.origin()?.as_str().trim_end_matches('/').into(),
            revision,
        }))
    }
    pub fn bind(&self, gateway: &::registry::Gateway) -> Result<()> {
        self.gateway
            .set(gateway.console())
            .map_err(|_| Error::Conflict("registry console already bound".into()))
    }
}
impl Registry for Native {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        self.handle()?.repositories(prefix, after, limit)
    }
    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        self.handle()?.images(repo, manifests, after, limit)
    }
    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.handle()?.manifest(repo, reference)
    }
    fn create_repository(&self, repo: &str) -> Result<()> {
        self.handle()?.create_repository(repo)
    }
    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.handle()?.delete(repo, reference, revision)
    }
}
impl auth::user::registry::Registry for Native {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }
    fn policy_revision(&self) -> &str {
        &self.revision
    }
    fn grants(&self, identity: &Identity, repo: Option<&str>) -> Grants {
        super::super::backend::registry::console_grants(&self.roles, identity, repo)
    }
}
