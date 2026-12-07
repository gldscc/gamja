//! Block owner and optional cold-storage handle mounted on `gamja-agent:7000`.

use contracts::{
    block::{BlockAdmin, BlockOwner},
    routing::ShardId,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ColdSettings {
    pub frame_bytes: Option<usize>,
    #[serde(default)]
    pub adaptive: bool,
    #[serde(default = "cold_idle_seconds")]
    pub min_idle_seconds: u64,
}

const fn cold_idle_seconds() -> u64 {
    30
}

impl ColdSettings {
    pub fn resolve(&self) -> Result<pool::block::ColdConfig> {
        match (self.frame_bytes, self.adaptive) {
            (Some(bytes), false) => pool::block::ColdConfig::new(bytes, self.min_idle_seconds),
            (None, true) => pool::block::ColdConfig::adaptive(self.min_idle_seconds),
            _ => Err(Error::InvalidArgument(
                "Cold config needs frame_bytes or adaptive = true".into(),
            )),
        }
    }
}

pub struct BlockHandle(Arc<pool::approval::Block>);

impl BlockHandle {
    pub fn open(
        owner: &pool::approval::Owner,
        shard: ShardId,
        cold: Option<pool::block::ColdConfig>,
        standalone_attachment_recovery: bool,
    ) -> Result<Self> {
        let mut block = owner.runtime().block_owner(shard);
        if let Some(config) = cold {
            block = block.with_cold_storage(config)?;
        }
        if standalone_attachment_recovery {
            block = block.with_standalone_attachment_recovery();
        }
        Ok(Self(Arc::new(block)))
    }

    pub fn shard(&self) -> ShardId {
        self.0.shard()
    }

    pub fn block_owner(&self) -> Arc<dyn BlockOwner> {
        self.0.clone()
    }

    pub fn block_admin(&self) -> Arc<dyn BlockAdmin> {
        self.0.clone()
    }

    pub fn cold_stats(&self) -> Option<pool::block::ColdStats> {
        self.0.cold_stats()
    }

    /// Create a zero-copy COW branch clone over `source_volume` via `pool::block::clone_volume_cow_branch`.
    pub fn clone_volume_cow_branch(
        &self,
        store: Arc<volume::Store>,
        source_volume: contracts::block::VolumeId,
        branch_id: contracts::branch::BranchId,
        as_of: Option<contracts::branch::AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        pool::block::clone_volume_cow_branch(
            store,
            self.shard(),
            source_volume,
            branch_id,
            as_of,
            Arc::clone(self.0.slab_port()),
        )
    }

    /// Open an existing zero-copy COW branch clone over `volume`.
    pub fn open_volume_cow_branch(
        &self,
        store: Arc<volume::Store>,
        volume: contracts::block::VolumeId,
        branch_id: contracts::branch::BranchId,
        as_of: Option<contracts::branch::AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        pool::block::open_volume_cow_branch(
            store,
            self.shard(),
            volume,
            branch_id,
            as_of,
            Arc::clone(self.0.slab_port()),
        )
    }
}
