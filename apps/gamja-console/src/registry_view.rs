//! Remote OCI registry browser adapter over `PooledObjectClient("protocol:registry")`
//! and `PooledStateClient("registry")` (zero local storage state).

use crate::{config::RegistryRole, encode_hex};
use auth::{identity::Identity, user::registry::Grants};
use contracts::{
    ObjectService, StateStore,
    registry::{Image, Manifest, Page, Registry},
};
use http::HeaderMap;
use model::{ChunkId, DatasetId, Error, Result};
use registry::{Action, Authorizer};
use std::{net::IpAddr, path::PathBuf, sync::Arc};

struct DenyProtocolAuthorizer;

#[async_trait::async_trait]
impl Authorizer for DenyProtocolAuthorizer {
    async fn authorize(
        &self,
        _peer: IpAddr,
        _headers: &HeaderMap,
        _repository: Option<&str>,
        _action: Action,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"Gamja Registry\", charset=\"UTF-8\"".into()
    }
}

pub struct RemoteRegistryView {
    _gateway: registry::Gateway,
    console: registry::console::Console,
    roles: Vec<RegistryRole>,
    endpoint: String,
    revision: String,
}

impl RemoteRegistryView {
    pub fn new(
        objects: Arc<dyn ObjectService>,
        records: Arc<dyn StateStore>,
        work_directory: PathBuf,
        endpoint: String,
        roles: Vec<RegistryRole>,
    ) -> Result<Arc<Self>> {
        let bytes = serde_json::to_vec(&roles).map_err(|e| Error::Backend(Box::new(e)))?;
        let revision = encode_hex(&ChunkId::from_bytes(&bytes).0);
        let cfg = registry::Config::new(DatasetId(u64::MAX), work_directory);
        let gateway =
            registry::Gateway::new(objects, records, cfg, Arc::new(DenyProtocolAuthorizer))?;
        let console = gateway.console();
        Ok(Arc::new(Self {
            _gateway: gateway,
            console,
            roles,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            revision,
        }))
    }
}

impl Registry for RemoteRegistryView {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        self.console.repositories(prefix, after, limit)
    }

    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        self.console.images(repo, manifests, after, limit)
    }

    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.console.manifest(repo, reference)
    }

    fn create_repository(&self, repo: &str) -> Result<()> {
        self.console.create_repository(repo)
    }

    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.console.delete(repo, reference, revision)
    }
}

impl auth::user::registry::Registry for RemoteRegistryView {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn policy_revision(&self) -> &str {
        &self.revision
    }

    fn grants(&self, identity: &Identity, repo: Option<&str>) -> Grants {
        let mut out = Grants::default();
        for role in self.roles.iter().filter(|r| selected(r, identity)) {
            out.any_access |= role.catalog
                || role
                    .repositories
                    .iter()
                    .any(|g| g.pull || g.push || g.delete);
            out.any_push |= role.repositories.iter().any(|g| g.push);
            out.any_pull |= role.repositories.iter().any(|g| g.pull);
            out.catalog |= role.catalog;
            if permitted(role, repo, Action::Pull) {
                out.pull = true;
                out.pull_aliases.push(role.name.clone());
            }
            if permitted(role, repo, Action::Push) {
                out.push = true;
                out.push_aliases.push(role.name.clone());
            }
            out.delete |= permitted(role, repo, Action::Delete);
        }
        out
    }
}

fn selected(role: &RegistryRole, identity: &Identity) -> bool {
    role.enabled
        && (role.allow_any_authenticated
            || role.subjects_any.contains(&identity.subject)
            || role.groups_any.iter().any(|g| identity.groups.contains(g))
            || role.roles_any.iter().any(|r| identity.roles.contains(r)))
}

fn permitted(role: &RegistryRole, repository: Option<&str>, action: Action) -> bool {
    match action {
        Action::Discover => true,
        Action::Catalog => role.catalog,
        Action::Pull | Action::Push | Action::Delete => repository.is_some_and(|repo| {
            role.repositories.iter().any(|grant| {
                glob(&grant.repository, repo)
                    && match action {
                        Action::Pull => grant.pull,
                        Action::Push => grant.push,
                        Action::Delete => grant.delete,
                        _ => false,
                    }
            })
        }),
    }
}

fn glob(pattern: &str, value: &str) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while j < v.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == v[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            i += 1;
            retry = j;
        } else if let Some(s) = star {
            retry += 1;
            j = retry;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}
