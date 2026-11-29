//! RBAC- and tenant-scoped User Table operations and ownership persistence.

use super::{ApiResult, UserOpsService};
use crate::{
    http_router::user_routes::UserHttpAuth,
    shared::{proxy_transport::ProxyTransport, state_store::load_state_entries},
    user_tables_ops::{
        CreateUserTableRequest, TableItemsQueryRequest, TableItemsResponse, UserTablesResponse,
        authorize_table_access, create_user_table, delete_table_item, delete_user_table,
        list_scoped_tables, put_table_item, query_table_items, update_table_item,
    },
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

impl UserOpsService {
    async fn run_table_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&AgentPool, Option<&ControllerClient>) -> Result<T> + Send + 'static,
    {
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        ProxyTransport::run_blocking(label, move || task(&pool, ctrl.as_ref())).await
    }

    pub async fn list_tables(&self, auth: &UserHttpAuth) -> ApiResult<UserTablesResponse> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        let principal = auth.principal.clone();
        let is_admin = auth.is_admin;
        let rules = auth.effective_rules().to_vec();
        Ok(self
            .run_table_blocking("list tables failed", move |pool, ctrl| {
                Ok(list_scoped_tables(
                    pool, ctrl, &principal, is_admin, rbac, &rules, &owners,
                ))
            })
            .await?)
    }

    pub async fn create_table(
        &self,
        auth: &UserHttpAuth,
        req: CreateUserTableRequest,
    ) -> ApiResult<Value> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        authorize_table_access(
            &auth.principal,
            auth.is_admin,
            rbac,
            auth.effective_rules(),
            &req.name,
            "create",
            owners.get(&req.name).map(String::as_str),
        )?;
        let table_name = req.name.clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let view = tokio::task::spawn_blocking(move || create_user_table(ctrl.as_ref(), req))
            .await
            .map_err(|_| Error::ResourceExhausted("create table failed".into()))??;
        self.save_table_owner(&table_name, &auth.principal)?;
        Ok(serde_json::to_value(view).map_err(|e| Error::Backend(Box::new(e)))?)
    }

    pub async fn authorize_table(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        action: &str,
    ) -> ApiResult<()> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        authorize_table_access(
            &auth.principal,
            auth.is_admin,
            rbac,
            auth.effective_rules(),
            table_name,
            action,
            owners.get(table_name).map(String::as_str),
        )?;
        Ok(())
    }

    pub async fn delete_table(&self, auth: &UserHttpAuth, table_name: &str) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete").await?;
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        tokio::task::spawn_blocking(move || delete_user_table(ctrl.as_ref(), &name))
            .await
            .map_err(|_| Error::ResourceExhausted("delete table failed".into()))??;
        self.remove_table_owner(table_name)?;
        Ok(serde_json::json!({ "deleted": true, "table_name": table_name }))
    }

    pub async fn query_table_items(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: TableItemsQueryRequest,
    ) -> ApiResult<TableItemsResponse> {
        self.authorize_table(auth, table_name, "query").await?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table query failed", move |pool, ctrl| {
                query_table_items(pool, ctrl, &name, req)
            })
            .await?)
    }

    pub async fn put_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        item: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "put").await?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table put failed", move |pool, ctrl| {
                put_table_item(pool, ctrl, &name, item)
            })
            .await?)
    }

    pub async fn update_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        key: Value,
        updates: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "update").await?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table update failed", move |pool, ctrl| {
                update_table_item(pool, ctrl, &name, key, updates)
            })
            .await?)
    }

    pub async fn delete_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        key: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete").await?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table delete failed", move |pool, ctrl| {
                delete_table_item(pool, ctrl, &name, key)
            })
            .await?)
    }

    pub(crate) fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        let mut map = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("table owner lock poisoned".into()))?
            .table_owners
            .clone();
        load_state_entries(self.state.as_deref(), "cu/table-owner/", 8, |key, raw| {
            if let Some(name) = key.strip_prefix("cu/table-owner/")
                && let Ok(owner) = std::str::from_utf8(raw)
            {
                map.insert(name.to_owned(), owner.to_owned());
            }
        });
        Ok(map)
    }

    pub(crate) fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        if let Some(state) = &self.state {
            state.save(&format!("cu/table-owner/{table}"), owner.as_bytes())?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("table owner lock poisoned".into()))?;
        guard
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    pub(crate) fn remove_table_owner(&self, table: &str) -> Result<()> {
        if let Some(state) = &self.state {
            state.remove(&format!("cu/table-owner/{table}"))?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("table owner lock poisoned".into()))?;
        guard.table_owners.remove(table);
        Ok(())
    }
}
