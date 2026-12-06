//! Cursor-paginated listing (`<= 1000` per page) for namespaces, policies, roles, and resource policies.

use super::{AuthzStore, NS_PREFIX, RESOURCE_S3_PREFIX, decode_json};
use crate::authz::types::{
    ManagedPolicyRecord, NamespaceRecord, PageResult, ResourcePolicyRecord, RoleRecord,
};
use contracts::{StateStore, authz::validate_namespace, state::MAX_STATE_BATCH};
use model::Result;
use serde::de::DeserializeOwned;
use std::sync::Arc;

impl AuthzStore {
    /// Cursor-paginated namespace listing skipping sub-keys (`policy/`, `role/`, `meta/`) in O(1) seeks.
    pub fn list_namespaces(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<PageResult<NamespaceRecord>> {
        let cap = self.effective_page_limit(limit);
        let mut items = Vec::with_capacity(cap + 1);
        let mut after = cursor.map(super::ns_key);

        while items.len() <= cap {
            let batch_limit = (cap + 1 - items.len()).min(MAX_STATE_BATCH);
            let page = self.authz.list(NS_PREFIX, after.as_deref(), batch_limit)?;
            if page.keys.is_empty() {
                break;
            }
            let mut jumped = false;
            for key in &page.keys {
                let Some(tail) = key.strip_prefix(NS_PREFIX) else {
                    continue;
                };
                if let Some((sub_ns, _)) = tail.split_once('/') {
                    after = Some(format!("{NS_PREFIX}{sub_ns}/~"));
                    jumped = true;
                    break;
                }
                if let Some(rec) = self.load_json::<NamespaceRecord>(key)? {
                    items.push(rec);
                    if items.len() > cap {
                        break;
                    }
                }
                after = Some(key.clone());
            }
            if !jumped && page.next_cursor.is_none() {
                break;
            }
        }

        let next_cursor = if items.len() > cap {
            items.pop();
            items.last().map(|r| r.namespace.clone())
        } else {
            None
        };
        Ok(PageResult { items, next_cursor })
    }

    /// Cursor-paginated managed policy listing inside `ns`.
    pub fn list_policies(
        &self,
        ns: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<PageResult<ManagedPolicyRecord>> {
        validate_namespace(ns)?;
        let prefix = format!("{NS_PREFIX}{ns}/policy/");
        let after = cursor.map(|c| format!("{prefix}{c}"));
        self.list_prefixed(
            &self.authz,
            &prefix,
            after,
            limit,
            |rec: &ManagedPolicyRecord| rec.name.clone(),
        )
    }

    /// Cursor-paginated role listing inside `ns`.
    pub fn list_roles(
        &self,
        ns: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<PageResult<RoleRecord>> {
        validate_namespace(ns)?;
        let prefix = format!("{NS_PREFIX}{ns}/role/");
        let after = cursor.map(|c| format!("{prefix}{c}"));
        self.list_prefixed(&self.authz, &prefix, after, limit, |rec: &RoleRecord| {
            rec.name.clone()
        })
    }

    /// Cursor-paginated bucket resource policy listing (`authz-resource/v1/s3/`).
    pub fn list_resource_policies(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<PageResult<ResourcePolicyRecord>> {
        let after = cursor.map(|c| format!("{RESOURCE_S3_PREFIX}{c}"));
        self.list_prefixed(
            &self.resources,
            RESOURCE_S3_PREFIX,
            after,
            limit,
            |rec: &ResourcePolicyRecord| rec.bucket.clone(),
        )
    }

    fn list_prefixed<T: DeserializeOwned>(
        &self,
        store: &Arc<dyn StateStore>,
        prefix: &str,
        mut after: Option<String>,
        limit: usize,
        cursor_of: impl Fn(&T) -> String,
    ) -> Result<PageResult<T>> {
        let cap = self.effective_page_limit(limit);
        let mut items = Vec::with_capacity(cap + 1);
        while items.len() <= cap {
            let batch_limit = (cap + 1 - items.len()).min(MAX_STATE_BATCH);
            let page = store.list(prefix, after.as_deref(), batch_limit)?;
            if page.keys.is_empty() {
                break;
            }
            for key in &page.keys {
                if let Some(raw) = store.load(key)? {
                    items.push(decode_json::<T>(&raw)?);
                    if items.len() > cap {
                        break;
                    }
                }
                after = Some(key.clone());
            }
            if page.next_cursor.is_none() {
                break;
            }
        }
        let next_cursor = if items.len() > cap {
            items.pop();
            items.last().map(cursor_of)
        } else {
            None
        };
        Ok(PageResult { items, next_cursor })
    }
}
