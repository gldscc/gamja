#![forbid(unsafe_code)]
//! Real `gamja-agent` block volume & COW snapshot client over `__gamja_branch` (`BRANCH_STATE_NS`).

use crate::shared::controller_unavailable;
use contracts::{
    StateStore,
    block::{
        BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
        BlockVolumeRestoreResp, VolumeId,
    },
    branch::{
        BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX, BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX,
        BRANCH_KEY_BLOCK_VOLUME_GET_PREFIX, BRANCH_KEY_BLOCK_VOLUMES_LIST,
    },
};
use model::{Error, Result};
use std::sync::Arc;

/// Storage-backed block volume & COW snapshot port backed by `gamja-agent`.
pub(crate) trait BlockVolumePort: Send + Sync {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>>;
    fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>>;
    fn create_snapshot(&self, req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp>;
    fn restore_snapshot(&self, req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp>;
}

/// Live `StateStore`-backed client forwarding to `gamja-agent`'s `__gamja_branch` handler.
pub(crate) struct StateStoreBlockVolumeBackend {
    state: Arc<dyn StateStore>,
}

impl StateStoreBlockVolumeBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }

    fn load_json<T: serde::de::DeserializeOwned>(&self, key: &str, label: &str) -> Result<T> {
        let raw = self.state.load(key)?.ok_or_else(|| {
            Error::backend_message(format!("empty response from __gamja_branch {label}"))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption(format!("invalid __gamja_branch {label} JSON").into()))
    }
}

impl BlockVolumePort for StateStoreBlockVolumeBackend {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        self.load_json(BRANCH_KEY_BLOCK_VOLUMES_LIST, "block_volumes_list")
    }

    fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        let parsed = VolumeId::from_hex(volume_id)?;
        let canonical = parsed.to_hex();
        let Some(raw) = self
            .state
            .load(&format!("{BRANCH_KEY_BLOCK_VOLUME_GET_PREFIX}{canonical}"))?
        else {
            return Ok(None);
        };
        let info = serde_json::from_slice(&raw).map_err(|_| {
            Error::Corruption("invalid __gamja_branch block_volume_get JSON".into())
        })?;
        Ok(Some(info))
    }

    fn create_snapshot(&self, req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp> {
        req.source_volume.validate()?;
        let payload = serde_json::to_string(req).map_err(Error::backend)?;
        self.load_json(
            &format!("{BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX}{payload}"),
            "block_snapshot_create",
        )
    }

    fn restore_snapshot(&self, req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp> {
        let _ = VolumeId::from_hex(&req.volume_id)?;
        let payload = serde_json::to_string(req).map_err(Error::backend)?;
        self.load_json(
            &format!("{BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX}{payload}"),
            "block_snapshot_restore",
        )
    }
}

/// Fail-closed block volume backend used when no agent branch store is configured.
#[derive(Default)]
pub(crate) struct UnavailableBlockVolumeBackend;

impl BlockVolumePort for UnavailableBlockVolumeBackend {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        Err(controller_unavailable())
    }

    fn get_volume(&self, _volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        Err(controller_unavailable())
    }

    fn create_snapshot(&self, _req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp> {
        Err(controller_unavailable())
    }

    fn restore_snapshot(&self, _req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp> {
        Err(controller_unavailable())
    }
}

/// Facade over the live `gamja-agent` block volume & COW snapshot port.
pub(crate) struct BlockVolumeCatalog {
    backend: Arc<dyn BlockVolumePort>,
}

impl BlockVolumeCatalog {
    pub(crate) fn with_store(state: Option<Arc<dyn StateStore>>) -> Self {
        let backend: Arc<dyn BlockVolumePort> = match state {
            Some(store) => Arc::new(StateStoreBlockVolumeBackend::new(store)),
            None => Arc::new(UnavailableBlockVolumeBackend),
        };
        Self { backend }
    }

    pub(crate) fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        self.backend.list_volumes()
    }

    pub(crate) fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        self.backend.get_volume(volume_id)
    }

    pub(crate) fn create_snapshot(
        &self,
        req: &BlockBranchCloneReq,
    ) -> Result<BlockBranchCloneResp> {
        self.backend.create_snapshot(req)
    }

    pub(crate) fn restore_snapshot(
        &self,
        req: &BlockVolumeRestoreReq,
    ) -> Result<BlockVolumeRestoreResp> {
        self.backend.restore_snapshot(req)
    }
}
