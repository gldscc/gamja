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
    pub policy: Option<crate::policy::Policy>,
    pub rbac: Option<crate::rbac::Access>,
    pub revision: Option<String>,
}
impl Access {
    pub fn resource(&self, resource: &str, action: &str, object: &str) -> bool {
        self.rbac
            .as_ref()
            .map_or(self.is_admin, |p| p.allows(resource, action, object))
    }
    pub fn subtree(&self, resource: &str, action: &str, prefix: &str) -> bool {
        self.rbac
            .as_ref()
            .map_or(self.is_admin, |p| p.subtree(resource, action, prefix))
    }
    pub fn can_attempt(&self, resource: &str, action: &str) -> bool {
        self.rbac
            .as_ref()
            .map_or(self.is_admin, |p| p.can_attempt(resource, action))
    }
    pub fn visible(&self, bucket: &str, key: &str) -> bool {
        self.rbac
            .as_ref()
            .is_none_or(|p| p.allows("objects", "get", &format!("{bucket}/{key}")))
    }
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        if let Some(rbac) = &self.rbac {
            return rbac.s3(action, resource, false);
        }
        self.policy
            .as_ref()
            .is_none_or(|p| p.allows(action, resource))
    }
}
