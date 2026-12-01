//! Registry metadata stays behind the signed console session and repository authorization boundary.
use super::*;
use crate::user::registry::{Grants, Registry};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    repository: Option<String>,
    #[serde(default)]
    prefix: String,
    reference: Option<String>,
    after: Option<String>,
    #[serde(default)]
    manifests: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: String,
    repository: String,
    reference: Option<String>,
    revision: Option<String>,
}
struct Access {
    policy: crate::user::Access,
    identity: Option<crate::identity::Identity>,
    port: Arc<dyn Registry>,
}
impl Access {
    fn grants(&self, repo: Option<&str>) -> Grants {
        self.identity.as_ref().map_or_else(
            || Grants {
                any_access: true,
                any_pull: true,
                any_push: true,
                catalog: true,
                pull: true,
                push: true,
                delete: true,
                ..Default::default()
            },
            |id| self.port.grants(id, repo),
        )
    }
    fn allows(&self, action: &str, repo: &str, enabled: bool) -> bool {
        enabled
            && (self.identity.is_none()
                || self
                    .policy
                    .rbac
                    .as_ref()
                    .is_none_or(|p| p.allows("registry", action, repo)))
    }
}
impl Authority {
    async fn registry_work<T: Send + 'static>(
        &self,
        port: Arc<dyn Registry>,
        f: impl FnOnce(&dyn Registry) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .catalog_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("registry metadata workers busy".into()))?;
        tokio::task::spawn_blocking(move || {
            let result = f(port.as_ref());
            drop(port);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("registry metadata worker failed".into()))?
    }
    pub(super) async fn registry_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.config.console.is_none() {
            return Err(Error::NotFound);
        }
        let _permit = self.enter()?;
        let policy = self.session_access(cookie, Some(csrf)).await?;
        let Some(port) = self.config.user_registry.clone() else {
            return json(&serde_json::json!({"configured":false,"items":[],"next_cursor":null}));
        };
        let identity = self.session_identity(cookie).await?;
        let access = Access {
            policy,
            identity,
            port: port.clone(),
        };
        if request.uri().path() == "/console/api/user/registry/command" {
            self.check_write_allowed(&access.policy.principal, Some(&access.policy.upload_owner))?;
            let c: Command = body_json(request).await?;
            if c.repository.len() > 255 {
                return Err(Error::InvalidArgument("repository too long"));
            }
            let grants = access.grants(Some(&c.repository));
            match c.operation.as_str() {
                "create" => {
                    if !access.allows("push", &c.repository, grants.push) {
                        return Err(Error::Unauthorized);
                    }
                    self.registry_work(port, move |p| p.create_repository(&c.repository))
                        .await?;
                }
                "delete" => {
                    if !access.allows("delete", &c.repository, grants.delete) {
                        return Err(Error::Unauthorized);
                    }
                    let reference = c
                        .reference
                        .ok_or(Error::InvalidArgument("reference required"))?;
                    let revision = c
                        .revision
                        .ok_or(Error::InvalidArgument("revision required"))?;
                    if reference.len() > 128 || revision.len() > 128 {
                        return Err(Error::InvalidArgument("invalid registry reference"));
                    }
                    self.registry_work(port, move |p| {
                        p.delete(&c.repository, &reference, &revision)
                    })
                    .await?;
                }
                _ => return Err(Error::InvalidArgument("unknown registry command")),
            }
            return json(&serde_json::json!({"ok":true}));
        }
        self.check_read_allowed(&access.policy.principal, Some(&access.policy.upload_owner))?;
        let q: Query = body_json(request).await?;
        if q.prefix.len() > 255
            || q.repository.as_ref().is_some_and(|s| s.len() > 255)
            || q.reference.as_ref().is_some_and(|s| s.len() > 128)
            || q.after.as_ref().is_some_and(|s| s.len() > 5600)
        {
            return Err(Error::InvalidArgument("registry query exceeds bounds"));
        }
        let grants = access.grants(q.repository.as_deref());
        let endpoint = if grants.any_access || access.identity.is_none() {
            Some(port.endpoint().to_owned())
        } else {
            None
        };
        let can_catalog = access.allows("catalog", "*", grants.catalog);
        let can_connect = access.policy.rbac.as_ref().is_none_or(|rbac| {
            (grants.any_pull && rbac.can_attempt("registry", "pull"))
                || (grants.any_push && rbac.can_attempt("registry", "push"))
        }) && (grants.any_pull || grants.any_push);
        let repository_scope = q.repository.as_deref().unwrap_or("*").to_owned();
        let repo = repository_scope.as_str();
        let can_pull = access.allows("pull", repo, grants.pull);
        let can_push = access.allows("push", repo, grants.push);
        let can_delete = access.allows("delete", repo, grants.delete);
        let can_create = grants.any_push
            && (access.identity.is_none()
                || access
                    .policy
                    .rbac
                    .as_ref()
                    .is_none_or(|p| p.could_allow("registry", "push")));
        let revision = format!(
            "{}:{}",
            access.policy.revision.as_deref().unwrap_or(""),
            port.policy_revision()
        );
        let scope = if q.manifests {
            "registry:manifests"
        } else if q.repository.is_some() {
            "registry:tags"
        } else {
            "registry:repositories"
        };
        let cursor_scope = if q.repository.is_none() {
            format!("*:{}", q.prefix)
        } else {
            repo.into()
        };
        let after = q
            .after
            .as_ref()
            .map(|c| self.open_cursor(cookie, scope, &cursor_scope, &revision, c))
            .transpose()?;
        if let Some(reference) = q.reference {
            if !can_pull {
                return Err(Error::Unauthorized);
            }
            let repository = q
                .repository
                .ok_or(Error::InvalidArgument("repository required"))?;
            let details = self
                .registry_work(port, move |p| p.manifest(&repository, &reference))
                .await?;
            return catalog_json(
                &serde_json::json!({"configured":true,"manifest":details,"endpoint":endpoint,"can_pull":can_pull,"can_push":can_push,"can_delete":can_delete,"pull_aliases":grants.pull_aliases,"push_aliases":grants.push_aliases}),
            );
        }
        if let Some(repository) = q.repository {
            if !can_pull {
                return json(
                    &serde_json::json!({"configured":true,"items":[],"next_cursor":null,"endpoint":endpoint,"can_pull":false,"can_push":can_push,"can_delete":can_delete,"pull_aliases":grants.pull_aliases,"push_aliases":grants.push_aliases}),
                );
            }
            let mut page = self
                .registry_work(port.clone(), move |p| {
                    p.images(&repository, q.manifests, after.as_deref(), 20)
                })
                .await?;
            if page.items.len() > 20 {
                return Err(Error::ResourceExhausted(
                    "registry page exceeds bounds".into(),
                ));
            }
            page.next_cursor = page
                .next_cursor
                .map(|c| self.seal_cursor(cookie, scope, repo, &revision, &c))
                .transpose()?;
            return catalog_json(
                &serde_json::json!({"configured":true,"items":page.items,"next_cursor":page.next_cursor,"endpoint":endpoint,"can_pull":can_pull,"can_push":can_push,"can_delete":can_delete,"pull_aliases":grants.pull_aliases,"push_aliases":grants.push_aliases}),
            );
        }
        if !can_catalog {
            return json(
                &serde_json::json!({"configured":true,"items":[],"next_cursor":null,"endpoint":endpoint,"can_catalog":false,"can_create":can_create,"can_connect":can_connect}),
            );
        }
        let mut page = self
            .registry_work(port.clone(), move |p| {
                p.repositories(&q.prefix, after.as_deref(), 20)
            })
            .await?;
        if page.items.len() > 20 || page.items.iter().any(|n| n.len() > 255) {
            return Err(Error::ResourceExhausted(
                "registry page exceeds bounds".into(),
            ));
        }
        page.items
            .retain(|name| access.allows("pull", name, access.grants(Some(name)).pull));
        page.next_cursor = page
            .next_cursor
            .map(|c| self.seal_cursor(cookie, scope, &cursor_scope, &revision, &c))
            .transpose()?;
        catalog_json(
            &serde_json::json!({"configured":true,"items":page.items,"next_cursor":page.next_cursor,"endpoint":endpoint,"can_catalog":can_catalog,"can_create":can_create,"can_connect":can_connect}),
        )
    }
}
