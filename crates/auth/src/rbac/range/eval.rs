//! Per-space viewer range evaluation (buckets, file shares, registry) and pattern matching.

use super::{BucketRange, FileShareRange, RegistryRange, TargetScope};
use crate::{Authority, identity::Identity};
use std::collections::BTreeSet;

impl Authority {
    pub(super) fn compute_bucket_range(&self, access: &crate::user::Access) -> BucketRange {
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

    pub(super) fn compute_file_share_range(&self, access: &crate::user::Access) -> FileShareRange {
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

    pub(super) fn compute_registry_range(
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
}

pub(super) fn compute_access_level(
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

pub(super) fn collect_viewer_roles(access: &crate::user::Access) -> Vec<String> {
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
