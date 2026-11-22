use super::PoolPlacement;
use crate::block_rpc::{self, RelocationPeer, Security, loopback_writer};
use contracts::{admission::Credits, routing::ShardId};
use model::{Error, Result};
use pool::block::{JournalChoice, NativeBlockShard, RelocationAdmin};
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
    #[serde(default)]
    pub background_checkpoint: bool,
    #[serde(default)]
    pub pipeline_journal: bool,
    #[serde(default)]
    pub share_ready_execution: bool,
    pub journal_directory: Option<PathBuf>,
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
            if self.pipeline_journal {
                return Err(Error::InvalidArgument(
                    "online Block relocation requires a COW or sector journal source",
                ));
            }
        }
        let journal = self.journal_choice()?;
        if let Some(cold) = &self.cold {
            cold.resolve(journal)?;
        }
        if self.share_ready_execution && !self.pipeline_journal {
            return Err(Error::InvalidArgument(
                "share_ready_execution requires pipeline_journal",
            ));
        }
        if self.pipeline_journal && self.coalesce_writes {
            return Err(Error::InvalidArgument(
                "pipeline_journal requires its own journal directory and policy",
            ));
        }
        if self.background_checkpoint && self.journal_directory.is_none() {
            return Err(Error::InvalidArgument(
                "background checkpoint requires the block journal",
            ));
        }
        Ok(())
    }

    pub(crate) fn start(
        &self,
        pool: &pool::Pool,
        workers: usize,
        credits: Option<Arc<Credits>>,
    ) -> Result<(
        transport::ServerHandle,
        Arc<NativeBlockShard>,
        Option<Arc<RelocationAdmin>>,
    )> {
        let mut config = crate::block_rpc::settings(self.bind, &self.token_file)?;
        config.max_workers = workers;
        if credits.is_some() {
            let store = pool.raw_store();
            config.memory_reserve = Some(Arc::new(move |bytes| {
                Ok(Box::new(store.reserve_memory(bytes)?))
            }));
        }
        config.node_credits = credits;
        config.share_ready_execution = self.share_ready_execution;
        let journal = self.journal_choice()?;
        let mut owner = pool.block_owner(ShardId(self.shard), journal)?;
        if !matches!(journal, JournalChoice::Direct) && self.background_checkpoint {
            if workers > 1 {
                owner = owner.with_background_checkpoint();
            } else {
                owner = owner.with_projected_checkpoint();
            }
        }
        if let Some(cold) = &self.cold {
            if workers < 2 {
                return Err(Error::InvalidArgument(
                    "Cold Block storage requires at least two RPC workers",
                ));
            }
            owner = owner.with_cold_storage(cold.resolve(journal)?)?;
        }
        if self.coalesce_writes {
            owner = owner.with_coalesced_writes();
        }
        let owner = Arc::new(owner);
        let relocation = block_rpc::configure_admin(
            &mut config,
            &owner,
            self.admin_identity.as_deref(),
            self.relocation_target.as_ref(),
        )?;
        let server = if let Some(security) = &self.security {
            security.start(config, owner.clone())?
        } else {
            let writer = self
                .writer
                .as_deref()
                .ok_or(Error::InvalidArgument("embedded Block writer is missing"))?;
            transport::start_block(config, owner.clone(), loopback_writer(self.bind, writer)?)?
        };
        Ok((server, owner, relocation))
    }

    fn journal_choice(&self) -> Result<JournalChoice<'_>> {
        JournalChoice::select(self.journal_directory.as_deref(), self.pipeline_journal)
    }
}
