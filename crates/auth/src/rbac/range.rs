//! Permission-scoped Viewer Range introspection and draft RBAC policy simulation.
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    rbac::{self, Policy},
    scim::ScimEnrichment,
};
use model::Result;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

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

    fn compute_bucket_range(&self, access: &crate::user::Access) -> BucketRange {
        let mut targets = Vec::new();
        let mut can_write = false;
        let mut can_delete = false;
        if let Some(catalog) = &self.config.ports.user_catalog {
            for bucket in catalog.buckets() {
                if !access.allows(
                    contracts::iam_actions::s3::LIST_BUCKET,
                    &format!("arn:aws:s3:::{bucket}"),
                ) {
                    continue;
                }
                let (allow_patterns, deny_patterns) =
                    collect_target_patterns(access.rbac.as_ref(), "objects", &format!("{bucket}/"));
                let can_put = can_target_action(
                    access,
                    "objects",
                    "put",
                    &bucket,
                    &format!("arn:aws:s3:::{bucket}/*"),
                );
                let can_del = can_target_action(
                    access,
                    "objects",
                    "delete",
                    &bucket,
                    &format!("arn:aws:s3:::{bucket}/*"),
                );
                can_write |= can_put;
                can_delete |= can_del;
                let mode = if can_put
                    && can_del
                    && deny_patterns.is_empty()
                    && allow_patterns
                        .iter()
                        .any(|p| p == "*" || p == &format!("{bucket}/*"))
                {
                    "full"
                } else if can_put || can_del {
                    "read_write"
                } else {
                    "read_only"
                };
                targets.push(TargetScope {
                    id: bucket.clone(),
                    name: bucket,
                    access: mode.into(),
                    read_only: !can_put && !can_del,
                    allow_patterns,
                    deny_patterns,
                });
            }
        }
        let can_create = access.can_attempt("buckets", "create");
        BucketRange {
            accessible: !targets.is_empty() || can_create,
            can_create,
            can_write,
            can_delete,
            count: targets.len(),
            targets,
        }
    }

    fn compute_file_share_range(&self, access: &crate::user::Access) -> FileShareRange {
        let mut targets = Vec::new();
        let mut can_write = false;
        let mut can_delete = false;
        let mut webdav = false;
        if let Some(files) = &self.config.ports.user_files {
            for share in files.shares() {
                if !access.resource("shares", "get", &share.id) {
                    continue;
                }
                let (allow_patterns, deny_patterns) = collect_target_patterns(
                    access.rbac.as_ref(),
                    "files",
                    &format!("{}/", share.id),
                );
                let can_list_root = access.resource("files", "list", &format!("{}/", share.id));
                webdav |= self.config.ports.webdav.is_some() && can_list_root;
                let can_put = !share.read_only
                    && can_target_action(
                        access,
                        "files",
                        "put",
                        &share.id,
                        &format!("{}/", share.id),
                    );
                let can_del = !share.read_only
                    && can_target_action(
                        access,
                        "files",
                        "delete",
                        &share.id,
                        &format!("{}/", share.id),
                    );
                can_write |= can_put;
                can_delete |= can_del;
                let mode = if share.read_only || (!can_put && !can_del) {
                    "read_only"
                } else if can_put && can_del && deny_patterns.is_empty() {
                    "full"
                } else {
                    "read_write"
                };
                targets.push(TargetScope {
                    id: share.id,
                    name: share.name,
                    access: mode.into(),
                    read_only: share.read_only || (!can_put && !can_del),
                    allow_patterns,
                    deny_patterns,
                });
            }
        }
        let can_create = access.can_attempt("shares", "create");
        FileShareRange {
            accessible: !targets.is_empty() || can_create,
            can_create,
            can_write,
            can_delete,
            webdav,
            count: targets.len(),
            targets,
        }
    }

    fn compute_registry_range(
        &self,
        access: &crate::user::Access,
        identity: Option<&Identity>,
    ) -> RegistryRange {
        let Some(port) = &self.config.ports.user_registry else {
            return RegistryRange {
                configured: false,
                accessible: false,
                can_catalog: false,
                can_pull: false,
                can_push: false,
                can_delete: false,
                patterns: Vec::new(),
            };
        };
        let grants = identity.map_or_else(
            || crate::user::registry::Grants {
                any_access: true,
                any_pull: true,
                any_push: true,
                catalog: true,
                pull: true,
                push: true,
                delete: true,
                ..Default::default()
            },
            |id| port.grants(id, None),
        );
        let can_catalog = grants.catalog
            && access
                .rbac
                .as_ref()
                .is_none_or(|p| p.allows("registry", "catalog", "*"));
        let can_pull = grants.any_pull
            && access
                .rbac
                .as_ref()
                .is_none_or(|p| p.could_allow("registry", "pull"));
        let can_push = grants.any_push
            && access
                .rbac
                .as_ref()
                .is_none_or(|p| p.could_allow("registry", "push"));
        let can_delete = (grants.delete || grants.any_push)
            && access
                .rbac
                .as_ref()
                .is_none_or(|p| p.could_allow("registry", "delete"));
        let patterns = access.rbac.as_ref().map_or_else(
            || vec!["*".into()],
            |p| {
                p.rules_matching_subject("registry")
                    .filter(|(_, _, deny, _)| !*deny)
                    .map(|(_, obj, _, _)| obj.to_owned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            },
        );
        RegistryRange {
            configured: true,
            accessible: grants.any_access && (can_catalog || can_pull || can_push),
            can_catalog,
            can_pull,
            can_push,
            can_delete,
            patterns,
        }
    }

    pub async fn simulate_viewer_range(
        &self,
        cookie: &str,
        csrf: &str,
        req: SimulateRequest,
    ) -> Result<ViewerRange> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "get", "policy")
            .await?;
        let draft_policy = req
            .draft_settings
            .map(|settings| Policy::new(settings).map(Arc::new))
            .transpose()?;
        let scim = if let Some(user_id) = req.scim_user_id.as_deref().filter(|s| !s.is_empty()) {
            self.scim_enrichment_by_id(user_id).await?.map(|(_, e)| e)
        } else {
            None
        };
        let issuer = match req.provider {
            IdentityProvider::Oidc => self
                .config
                .providers
                .oidc
                .as_ref()
                .map(|o| o.issuer.clone())
                .unwrap_or_else(|| "https://idp.example.com".into()),
            IdentityProvider::Saml => self
                .config
                .providers
                .saml
                .as_ref()
                .map(|s| s.core.entity_id.clone())
                .unwrap_or_else(|| "https://saml.example.com/idp".into()),
            IdentityProvider::Scim => "scim://directory".into(),
            IdentityProvider::Local => "local".into(),
        };
        let mut identity = Identity {
            provider: req.provider,
            issuer,
            subject: if req.subject.trim().is_empty() {
                "preview-user".into()
            } else {
                req.subject.trim().to_owned()
            },
            email: req.email,
            display_name: scim.as_ref().and_then(|s| s.display_name.clone()),
            groups: req.groups,
            roles: req.roles,
            claims: Default::default(),
        };
        if let Some(s) = &scim {
            for g in &s.groups {
                if !identity.groups.contains(g) && identity.groups.len() < 64 {
                    identity.groups.push(g.clone());
                }
            }
            for r in &s.roles {
                if !identity.roles.contains(r) && identity.roles.len() < 64 {
                    identity.roles.push(r.clone());
                }
            }
            if !identity.groups.is_empty() {
                identity
                    .claims
                    .insert("scim_groups".into(), identity.groups.clone());
            }
        }
        identity.validate()?;
        let build_range = |policy: Option<&Arc<Policy>>| {
            let bound = policy.map(|p| p.bind(&identity));
            let is_admin = bound
                .as_ref()
                .is_some_and(|b| b.allows("admin", "access", "*"));
            let role_str = bound
                .as_ref()
                .map(|b| b.roles().collect::<Vec<_>>().join(", "));
            let access = crate::user::Access {
                is_admin,
                principal: identity.subject.clone(),
                upload_owner: identity.principal("web-upload"),
                role: role_str,
                policy: None,
                revision: policy.map(|p| p.revision().to_owned()),
                rbac: bound,
            };
            self.compute_viewer_range(&access, Some(&identity), scim.as_ref())
        };
        let range = match draft_policy.as_ref() {
            Some(policy) => build_range(Some(policy)),
            None => self.with_rbac(build_range),
        };
        Ok(range)
    }
}

fn compute_access_level(
    access: &crate::user::Access,
    buckets: &BucketRange,
    files: &FileShareRange,
    registry: &RegistryRange,
) -> &'static str {
    let any_space = !buckets.targets.is_empty() || !files.targets.is_empty() || registry.accessible;
    let any_write = buckets.can_write
        || buckets.can_create
        || files.can_write
        || files.can_create
        || registry.can_push;
    if access.is_admin && access.rbac.is_none() {
        "full_admin"
    } else if access.is_admin {
        "scoped_admin"
    } else if any_write {
        "scoped_editor"
    } else if any_space {
        "read_only"
    } else {
        "restricted"
    }
}

fn collect_viewer_roles(access: &crate::user::Access) -> Vec<String> {
    access.rbac.as_ref().map_or_else(
        || {
            access
                .role
                .as_ref()
                .map(|r| {
                    r.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        },
        |p| p.roles().map(str::to_owned).collect(),
    )
}

fn can_target_action(
    access: &crate::user::Access,
    resource: &str,
    action: &str,
    target_id: &str,
    fallback_obj: &str,
) -> bool {
    if let Some(rbac) = &access.rbac {
        let prefix = format!("{target_id}/");
        let has_specific = rbac
            .rules_matching_subject(resource)
            .any(|(act, obj, deny, _)| {
                !deny
                    && (act == "*" || act == action)
                    && (obj == "*"
                        || obj.starts_with(&prefix)
                        || prefix.starts_with(obj.split('*').next().unwrap_or("")))
            });
        if has_specific {
            return true;
        }
    }
    if resource == "objects" {
        let s3_action = if action == "delete" {
            contracts::iam_actions::s3::DELETE_OBJECT
        } else {
            contracts::iam_actions::s3::PUT_OBJECT
        };
        access.allows(s3_action, fallback_obj)
    } else {
        access.resource(resource, action, fallback_obj)
    }
}

fn collect_target_patterns(
    rbac: Option<&crate::rbac::Access>,
    resource: &str,
    target_prefix: &str,
) -> (Vec<String>, Vec<String>) {
    let Some(rbac) = rbac else {
        return (vec!["*".into()], Vec::new());
    };
    let mut allow = BTreeSet::new();
    let mut deny = BTreeSet::new();
    for (action, obj, is_deny, _) in rbac.rules_matching_subject(resource) {
        let fixed = obj.split('*').next().unwrap_or("");
        let matches_target =
            obj == "*" || obj.starts_with(target_prefix) || target_prefix.starts_with(fixed);
        if !matches_target {
            continue;
        }
        let label = format!("{action}:{obj}");
        if is_deny {
            deny.insert(label);
        } else {
            allow.insert(label);
        }
    }
    (allow.into_iter().collect(), deny.into_iter().collect())
}
