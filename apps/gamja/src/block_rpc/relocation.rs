//! Shared composition and lifecycle for native Block relocation.
use super::{BlockHandle, Security, identity, read_pem, settings};
use contracts::routing::ShardId;
use model::{Error, Result};
use pool::block::RelocationAdmin;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use transport::{BlockAdminClient, BlockAdminPeer, ClientConfig, ServerConfig};

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RelocationPeer {
    address: SocketAddr,
    pool: String,
    token_file: PathBuf,
    ca_file: PathBuf,
    certificate_file: PathBuf,
    key_file: PathBuf,
}

impl RelocationPeer {
    pub(crate) fn resolve_paths(&mut self, base: &Path) {
        for path in [
            &mut self.token_file,
            &mut self.ca_file,
            &mut self.certificate_file,
            &mut self.key_file,
        ] {
            if !path.is_absolute() {
                *path = base.join(&*path);
            }
        }
    }

    pub(crate) fn validate(
        &self,
        security: Option<&Security>,
        admin: Option<&str>,
        workers: usize,
    ) -> Result<()> {
        identity(&self.pool)?;
        if admin.is_none() || workers < 2 || !matches!(security, Some(Security::Mtls { .. })) {
            return Err(Error::InvalidArgument(
                "outbound Block relocation requires mTLS administration and two existing workers",
            ));
        }
        Ok(())
    }

    pub(crate) fn connect(&self, shard: ShardId) -> Result<BlockAdminClient> {
        let settings = settings(self.address, &self.token_file)?;
        BlockAdminClient::with_tls(
            ClientConfig::new(self.address, settings.token),
            shard,
            identity(&self.pool)?,
            &read_pem(&self.ca_file)?,
            &read_pem(&self.certificate_file)?,
            &read_pem(&self.key_file)?,
        )
    }
}

pub(crate) fn configure_admin(
    config: &mut ServerConfig,
    owner: &BlockHandle,
    admin: Option<&str>,
    target: Option<&RelocationPeer>,
) -> Result<Option<Arc<RelocationAdmin>>> {
    let Some(admin) = admin else {
        if target.is_some() {
            return Err(Error::InvalidArgument(
                "Block relocation requires an administrator",
            ));
        }
        return Ok(None);
    };
    let source = target
        .map(|target| {
            let client = Arc::new(target.connect(owner.shard())?);
            match owner {
                BlockHandle::Direct(direct) => RelocationAdmin::new(direct.clone(), client),
                BlockHandle::Shared(shared) => RelocationAdmin::new_shared(shared.clone(), client),
            }
            .map(Arc::new)
        })
        .transpose()?;
    config.block_admin = Some(BlockAdminPeer {
        input_reserved: config.memory_reserve.is_some(),
        identity: identity(admin)?,
        owner: match &source {
            Some(source) => source.clone(),
            None => owner.block_admin(),
        },
    });
    Ok(source)
}

pub(crate) async fn quiesce_relocation(source: &RelocationAdmin, deadline: Instant) -> Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::ResourceExhausted(
                "Block relocation did not stop before drain deadline".into(),
            ));
        }
        if source.try_quiesce()? {
            return Ok(());
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(5))).await;
    }
}
