use super::PoolPlacement;
use crate::block_rpc::{self, BlockHandle, RelocationPeer, Security};
use contracts::{admission::Credits, routing::ShardId};
use model::{Error, Result};
use pool::block::RelocationAdmin;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    pub shard: u32,
    pub(crate) security: Security,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relocation_target: Option<RelocationPeer>,
    pub(crate) cold: Option<crate::block_rpc::ColdSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolPlacement>,
}

impl Block {
    pub(super) fn validate(&self, workers: usize) -> Result<()> {
        self.security
            .validate(self.bind, self.admin_identity.as_deref())?;
        if let Some(target) = &self.relocation_target {
            target.validate(&self.security, self.admin_identity.as_deref(), workers)?;
        }
        if let Some(cold) = &self.cold {
            cold.resolve()?;
        }
        Ok(())
    }

    pub(crate) fn start(
        &self,
        owner: &pool::approval::Owner,
        workers: usize,
        credits: Option<Arc<Credits>>,
    ) -> Result<(
        transport::ServerHandle,
        Arc<BlockHandle>,
        Option<Arc<RelocationAdmin>>,
    )> {
        let mut config = crate::block_rpc::settings(self.bind, &self.token_file)?;
        config.max_workers = workers;
        if credits.is_some() {
            let store = owner.raw_store();
            config.memory_reserve = Some(Arc::new(move |bytes| {
                Ok(Box::new(store.reserve_memory(bytes)?))
            }));
        }
        config.node_credits = credits;
        let cold = match &self.cold {
            Some(cold) => {
                if workers < 2 {
                    return Err(Error::InvalidArgument(
                        "Cold Block storage requires at least two RPC workers",
                    ));
                }
                Some(cold.resolve()?)
            }
            None => None,
        };
        let handle = Arc::new(BlockHandle::open(owner, ShardId(self.shard), cold, false)?);
        let relocation = block_rpc::configure_admin(
            &mut config,
            &handle,
            self.admin_identity.as_deref(),
            self.relocation_target.as_ref(),
        )?;
        let server = self.security.start(config, handle.block_owner())?;
        Ok((server, handle, relocation))
    }
}
