//! Cursor-paginated listing (`<= 1000` per page) and `by_epoch` GSI incremental sync.

use super::{AuthzStore, NS_PREFIX, RESOURCE_S3_PREFIX, decode_json};
use crate::{
    authz::types::{
        ManagedPolicyRecord, NamespaceRecord, PageResult, ResourcePolicyRecord, RoleRecord,
    },
    table_store::AuthTable,
};
use contracts::{authz::validate_namespace, table::MAX_QUERY_LIMIT};
use model::Result;
use serde::de::DeserializeOwned;

impl AuthzStore {
    /// Cursor-paginated namespace listing via `pk = "namespaces"` in `_gamja.auth.policies`.
    pub fn list_namespaces(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<PageResult<NamespaceRecord>> {
        let after = cursor.map(super::ns_key);
        self.list_prefixed(
            &self.authz,
            NS_PREFIX,
            after,
            limit,
            |rec: &NamespaceRecord| rec.namespace.clone(),
        )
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

    /// Cursor-paginated bucket resource policy listing (`_gamja.auth.resource_policies`).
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

    /// Incremental sync of policies/namespaces mutated after `after_epoch` via `by_epoch` GSI.
    pub fn list_policy_changes_since_epoch(
        &self,
        after_epoch: u64,
        limit: usize,
    ) -> Result<Vec<(String, u64)>> {
        let rows = self.authz.list_since_epoch(after_epoch, limit)?;
        Ok(rows.into_iter().map(|r| (r.key, r.epoch)).collect())
    }

    fn list_prefixed<T: DeserializeOwned>(
        &self,
        store: &AuthTable,
        prefix: &str,
        mut after: Option<String>,
        limit: usize,
        cursor_of: impl Fn(&T) -> String,
    ) -> Result<PageResult<T>> {
        let cap = self.effective_page_limit(limit);
        let mut items = Vec::with_capacity(cap + 1);
        while items.len() <= cap {
            let batch_limit = (cap + 1 - items.len()).min(MAX_QUERY_LIMIT);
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
