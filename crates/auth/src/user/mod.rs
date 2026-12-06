//! User-scoped metadata catalog. Storage adapters never receive identity claims or choose policy.
pub mod registry;
pub mod remote_buckets;
pub mod remote_files;
pub mod storage;
pub mod uploads;
use model::Result;
use serde::Serialize;
#[derive(Debug, Serialize)]
pub struct Entry {
    pub key: String,
    pub size: u64,
    pub modified_unix_seconds: Option<u64>,
    pub version: Option<String>,
    pub content_hash: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Page {
    pub objects: Vec<Entry>,
    pub next_cursor: Option<String>,
}
mod cursor;
pub(crate) mod listing;
/// Read-only object bucket and key listing port for authenticated user browsing.
///
/// Adapters expose bucket names and cursor-paginated object [`Page`] results without
/// inspecting identity claims or making authorization decisions, which remain in the
/// authority layer.
pub trait Catalog: Send + Sync {
    fn buckets(&self) -> Vec<String>;
    /// Ordered UTF-8 keys (max4KiB), strictly after the exclusive key cursor.
    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page>;
}
pub(crate) struct Access {
    pub is_admin: bool,
    pub principal: String,
    pub upload_owner: String,
    pub role: Option<String>,
    pub authz_principal: Option<contracts::authz::Principal>,
    pub authorizer: std::sync::Arc<crate::authz::Authorizer>,
    pub registry_only: bool,
    pub revision: Option<String>,
}
impl Access {
    pub fn visible(&self, bucket: &str, key: &str) -> bool {
        self.allows(
            contracts::iam_actions::s3::GET_OBJECT,
            &format!("arn:aws:s3:::{bucket}/{key}"),
        )
    }

    pub fn allows(&self, action: &str, resource: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .authorize(p, &crate::authz::AuthzRequest::new(action, resource))
                .is_ok_and(|d| d.is_allow())
        })
    }

    pub fn allows_share(&self, action: &str, share: &str, path: &str) -> bool {
        let iam_action = match action {
            "list" | "share" => "webdav:List",
            "get" | "read" => "webdav:Read",
            "put" | "mkdir" | "write" => "webdav:Write",
            "delete" => "webdav:Delete",
            "lock" => "webdav:Lock",
            _ => return false,
        };
        let clean = path.trim_start_matches('/');
        if clean.is_empty() {
            self.allows(iam_action, &format!("arn:gamja:webdav:::share/{share}"))
                || self.allows(iam_action, &format!("arn:gamja:webdav:::share/{share}/*"))
        } else {
            self.allows(
                iam_action,
                &format!("arn:gamja:webdav:::share/{share}/{clean}"),
            )
        }
    }

    pub fn allows_container(&self, is_bucket: bool, op: &str, target: &str) -> bool {
        if is_bucket {
            let (action, arn) = match op {
                "list" => (
                    contracts::iam_actions::s3::LIST_ALL_MY_BUCKETS,
                    "*".to_owned(),
                ),
                "get" => (
                    contracts::iam_actions::s3::LIST_BUCKET,
                    format!("arn:aws:s3:::{target}"),
                ),
                "create" => (
                    contracts::iam_actions::s3::CREATE_BUCKET,
                    if target == "*" {
                        "*".to_owned()
                    } else {
                        format!("arn:aws:s3:::{target}")
                    },
                ),
                "delete" => (
                    contracts::iam_actions::s3::DELETE_BUCKET,
                    format!("arn:aws:s3:::{target}"),
                ),
                _ => return false,
            };
            self.allows(action, &arn)
        } else {
            let (action, arn) = match op {
                "list" => ("webdav:List", "*".to_owned()),
                "get" => ("webdav:List", format!("arn:gamja:webdav:::share/{target}")),
                "create" => (
                    "storage:CreateShare",
                    if target == "*" {
                        "*".to_owned()
                    } else {
                        format!("arn:gamja:webdav:::share/{target}")
                    },
                ),
                "delete" => (
                    "storage:DeleteShare",
                    format!("arn:gamja:webdav:::share/{target}"),
                ),
                _ => return false,
            };
            self.allows(action, &arn)
        }
    }

    pub fn allows_registry(&self, action: &str, repo: &str) -> bool {
        let iam_action = match action {
            "catalog" => "registry:Catalog",
            "pull" => "registry:Pull",
            "push" => "registry:Push",
            "delete" => "registry:Delete",
            _ => return false,
        };
        let resource = if action == "catalog" && repo == "*" {
            "arn:gamja:registry:::catalog".to_owned()
        } else {
            format!("arn:gamja:registry:::repository/{repo}")
        };
        self.allows(iam_action, &resource)
    }

    pub fn covers_bucket_read(&self, bucket: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .covers_prefix_unconditionally(
                    p,
                    contracts::iam_actions::s3::GET_OBJECT,
                    &format!("arn:aws:s3:::{bucket}/*"),
                )
                .unwrap_or(false)
        })
    }

    pub fn covers_share_read(&self, share_id: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        let target = format!("arn:gamja:webdav:::share/{share_id}/*");
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .covers_prefix_unconditionally(p, "webdav:Read", &target)
                .unwrap_or(false)
                && self
                    .authorizer
                    .covers_prefix_unconditionally(p, "webdav:List", &target)
                    .unwrap_or(false)
        })
    }
}
