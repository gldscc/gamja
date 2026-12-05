use super::{
    AgentPool, PooledAgentClient, PooledCatalogClient, PooledFilesClient, PooledObjectClient,
    PooledStateClient,
};
use crate::{
    client::{
        AgentClient, CatalogClient, FilesClient, ObjectClient, PooledTableClient, StateClient,
        TableClient,
    },
    control::ControllerClient,
    server::rbac,
};
use arc_swap::ArcSwapOption;
use contracts::{
    QuarantineSet, StateStore,
    replication::ReplicaGroupId,
    security_shield::{QUARANTINE_LIST_KEY, QuarantinedPrincipal, SHIELD_STATE_NS},
};
use model::{DatasetId, Error, Result};
use std::{net::SocketAddr, num::NonZeroU64, sync::Arc};

impl AgentPool {
    pub fn object_client(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        let (addr, cfg) = self.primary_target()?;
        ObjectClient::with_tls_config(cfg.client_config(addr), epoch, scope, cfg.tls)
    }

    pub fn state_client(&self, namespace: &str) -> Result<StateClient> {
        let (addr, cfg) = self.primary_target()?;
        StateClient::with_tls_config(cfg.client_config(addr), namespace, cfg.tls)
    }

    pub fn files_client(&self, dataset: Option<DatasetId>) -> Result<FilesClient> {
        let (addr, cfg) = self.primary_target()?;
        FilesClient::with_tls_config(cfg.client_config(addr), dataset, cfg.tls)
    }

    pub fn catalog_client(&self) -> Result<CatalogClient> {
        let (addr, cfg) = self.primary_target()?;
        CatalogClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client(&self) -> Result<AgentClient> {
        let (addr, cfg) = self.primary_target()?;
        AgentClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client_for(&self, node_id: &str) -> Result<AgentClient> {
        let (addr, cfg) = self.node_target(node_id)?;
        AgentClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn table_client(&self) -> Result<TableClient> {
        let (addr, cfg) = self.primary_target()?;
        TableClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn table_client_for_group(&self, group_id: ReplicaGroupId) -> Result<TableClient> {
        let ep = self.group_endpoint(group_id)?;
        self.table_client_at(ep.address)
    }

    pub fn table_client_at(&self, address: SocketAddr) -> Result<TableClient> {
        let cfg = self.pool_config();
        if cfg.tls.is_none() && !address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback table client endpoint requires mTLS".into(),
            ));
        }
        TableClient::with_tls_config(cfg.client_config(address), cfg.tls)
    }

    /// Build a live hot-swapping [`PooledObjectClient`] bound to this pool.
    pub fn pooled_objects(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<PooledObjectClient> {
        if let Some(s) = scope {
            rbac::validate_object_scope(s)?;
        }
        Ok(PooledObjectClient {
            pool: self.clone(),
            epoch,
            scope: scope.map(str::to_owned),
            cached: Arc::new(ArcSwapOption::empty()),
        })
    }

    /// Build a live hot-swapping [`PooledStateClient`] bound to `namespace`.
    pub fn pooled_state(&self, namespace: &str) -> Result<PooledStateClient> {
        rbac::validate_state_namespace(namespace)?;
        Ok(PooledStateClient {
            pool: self.clone(),
            namespace: namespace.to_owned(),
            cached: Arc::new(ArcSwapOption::empty()),
        })
    }

    /// Build a live hot-swapping [`PooledFilesClient`] scoped to `dataset`.
    pub fn pooled_files(&self, dataset: Option<DatasetId>) -> PooledFilesClient {
        PooledFilesClient {
            pool: self.clone(),
            dataset,
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a live hot-swapping [`PooledCatalogClient`] bound to this pool.
    pub fn pooled_catalog(&self) -> PooledCatalogClient {
        PooledCatalogClient {
            pool: self.clone(),
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a live hot-swapping [`PooledAgentClient`] bound to this pool.
    pub fn pooled_agent(&self) -> PooledAgentClient {
        PooledAgentClient {
            pool: self.clone(),
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a partition-routed, directory-caching [`PooledTableClient`] bound to this pool.
    pub fn pooled_table(&self) -> PooledTableClient {
        PooledTableClient::new(self.clone(), None)
    }

    /// Build a partition-routed [`PooledTableClient`] backed by [`ControllerClient`] directory refreshes.
    pub fn pooled_table_with_controller(&self, controller: ControllerClient) -> PooledTableClient {
        PooledTableClient::new(self.clone(), Some(controller))
    }

    /// Resolve the lazily-initialized, generation-cached [`StateClient`] for `SHIELD_STATE_NS`.
    pub(super) fn shield_state_client(&self) -> Result<Arc<StateClient>> {
        super::resolve_cached(self, &self.inner.shield_state, || {
            self.state_client(SHIELD_STATE_NS)
        })
    }

    /// Load the current quarantined principal list from the agent's `__gamja_shield` state namespace.
    ///
    /// Reuses the pool's generation-cached [`StateClient`] across polls and rebuilds only when
    /// the pool generation advances (topology update, failover, or live mTLS reload).
    /// Returns `Ok(None)` if the agent has not published a `quarantine_list` key yet.
    pub fn load_quarantine_list(&self) -> Result<Option<Vec<QuarantinedPrincipal>>> {
        let store = self.shield_state_client()?;
        let Some(bytes) = store.load(QUARANTINE_LIST_KEY)? else {
            return Ok(None);
        };
        let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(&bytes).map_err(|_| {
            Error::InvalidArgument("invalid quarantine_list JSON from agent".into())
        })?;
        Ok(Some(records))
    }

    /// Fetch the quarantined principal list from the agent and atomically replace `quarantine`.
    ///
    /// Returns `Ok(Some(records))` when the agent returned a list and `quarantine` was updated,
    /// or `Ok(None)` when the `quarantine_list` key was absent.
    pub fn sync_quarantine_set(
        &self,
        quarantine: &QuarantineSet,
    ) -> Result<Option<Vec<QuarantinedPrincipal>>> {
        let Some(records) = self.load_quarantine_list()? else {
            return Ok(None);
        };
        quarantine.replace_list(records.clone())?;
        Ok(Some(records))
    }
}
