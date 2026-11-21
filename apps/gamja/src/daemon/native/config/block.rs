use super::PoolPlacement;
use contracts::{admission::Credits, routing::ShardId};
use model::{Error, Result};
use pool::block::{JournalChoice, NativeBlockShard};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    pub shard: u32,
    pub writer: String,
    #[serde(default)]
    pub coalesce_writes: bool,
    #[serde(default)]
    pub sector_dsync: bool,
    #[serde(default)]
    pub projected_checkpoint: bool,
    #[serde(default)]
    pub background_checkpoint: bool,
    #[serde(default)]
    pub checkpoint_with_s3: bool,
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
    pub(super) fn validate(&self) -> Result<()> {
        if !self.bind.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "embedded block owner requires loopback",
            ));
        }
        crate::block_rpc::identity(&self.writer)?;
        let journal = self.journal_choice()?;
        if let Some(cold) = &self.cold {
            cold.resolve(journal)?;
        }
        if self.share_ready_execution && !self.pipeline_journal {
            return Err(Error::InvalidArgument(
                "share_ready_execution requires pipeline_journal",
            ));
        }
        if self.pipeline_journal
            && (self.coalesce_writes
                || self.sector_dsync
                || self.projected_checkpoint
                || self.checkpoint_with_s3)
        {
            return Err(Error::InvalidArgument(
                "pipeline_journal requires its own journal directory and policy",
            ));
        }
        if self.sector_dsync && self.journal_directory.is_none() {
            return Err(Error::InvalidArgument(
                "sector_dsync requires the block journal",
            ));
        }
        if self.projected_checkpoint && self.journal_directory.is_none() {
            return Err(Error::InvalidArgument(
                "projected_checkpoint requires the block journal",
            ));
        }
        if (self.background_checkpoint || self.checkpoint_with_s3)
            && self.journal_directory.is_none()
        {
            return Err(Error::InvalidArgument(
                "background or shared checkpoint requires the block journal",
            ));
        }
        Ok(())
    }

    pub(crate) fn start(
        &self,
        pool: &pool::Pool,
        workers: usize,
        credits: Option<Arc<Credits>>,
    ) -> Result<(transport::ServerHandle, Arc<NativeBlockShard>)> {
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
        if !matches!(journal, JournalChoice::Direct) {
            if self.sector_dsync {
                owner = owner.with_sector_dsync();
            }
            let background = self.background_checkpoint || self.checkpoint_with_s3;
            if self.checkpoint_with_s3 && workers > 1 && pool.has_object_journal() {
                owner = owner.with_checkpoint_with_s3();
            } else if background && workers > 1 {
                owner = owner.with_background_checkpoint();
            } else if self.projected_checkpoint || background {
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
        let server = transport::start_block(
            config,
            owner.clone(),
            crate::block_rpc::identity(&self.writer)?,
        )?;
        Ok((server, owner))
    }

    fn journal_choice(&self) -> Result<JournalChoice<'_>> {
        JournalChoice::select(self.journal_directory.as_deref(), self.pipeline_journal)
    }
}
