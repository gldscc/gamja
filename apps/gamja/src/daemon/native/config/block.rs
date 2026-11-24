use super::PoolPlacement;
use crate::block_rpc::{self, BlockHandle, RelocationPeer, Security, loopback_writer};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<Security>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocation_target: Option<RelocationPeer>,
    #[serde(default)]
    pub coalesce_writes: bool,
    pub cold: Option<crate::block_rpc::ColdSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolPlacement>,
}

impl Block {
    pub(super) fn validate(&self, workers: usize) -> Result<()> {
        match (&self.security, &self.writer) {
            (Some(security), None) => {
                security.validate(self.bind, self.admin_identity.as_deref())?
            }
            (None, Some(writer)) if self.admin_identity.is_none() => {
                loopback_writer(self.bind, writer)?;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "embedded Block requires security or a legacy loopback writer; administration requires mTLS",
                ));
            }
        }
        if let Some(target) = &self.relocation_target {
            target.validate(
                self.security.as_ref(),
                self.admin_identity.as_deref(),
                workers,
            )?;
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
        let handle = Arc::new(BlockHandle::open(
            owner,
            ShardId(self.shard),
            cold,
            self.coalesce_writes,
            false,
            false,
        )?);
        let relocation = block_rpc::configure_admin(
            &mut config,
            &handle,
            self.admin_identity.as_deref(),
            self.relocation_target.as_ref(),
        )?;
        let server = if let Some(security) = &self.security {
            security.start(config, handle.block_owner())?
        } else {
            let writer = self
                .writer
                .as_deref()
                .ok_or(Error::InvalidArgument("embedded Block writer is missing"))?;
            transport::start_block(
                config,
                handle.block_owner(),
                loopback_writer(self.bind, writer)?,
            )?
        };
        Ok((server, handle, relocation))
    }
}
