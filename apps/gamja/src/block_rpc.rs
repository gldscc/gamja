#[path = "block_rpc/relocation.rs"]
mod relocation;
pub(crate) use relocation::{RelocationPeer, configure_admin, quiesce_relocation};

use contracts::{
    block::{BlockAdmin, BlockOwner},
    routing::ShardId,
};
use model::{Error, Result};
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use transport::ServerConfig;
use zeroize::Zeroizing;

pub(crate) enum BlockHandle {
    Direct(Arc<pool::block::NativeBlockShard>),
    Shared(Arc<pool::approval::Block>),
}

impl BlockHandle {
    pub(crate) fn open(
        owner: &pool::approval::Owner,
        shard: ShardId,
        cold: Option<pool::block::ColdConfig>,
        coalesce_writes: bool,
        cross_volume_coalescing: bool,
        standalone_attachment_recovery: bool,
    ) -> Result<Self> {
        match owner {
            pool::approval::Owner::Direct(pool) => {
                let mut block = pool.block_owner(shard);
                if let Some(config) = cold {
                    block = block.with_cold_storage(config)?;
                }
                if coalesce_writes {
                    block = if cross_volume_coalescing {
                        block.with_cross_volume_coalescing()
                    } else {
                        block.with_coalesced_writes()
                    };
                }
                if standalone_attachment_recovery {
                    block = block.with_standalone_attachment_recovery();
                }
                Ok(Self::Direct(Arc::new(block)))
            }
            pool::approval::Owner::Shared(runtime) => {
                let mut block = runtime.block_owner(shard);
                if let Some(config) = cold {
                    block = block.with_cold_storage(config)?;
                }
                if standalone_attachment_recovery {
                    block = block.with_standalone_attachment_recovery();
                }
                Ok(Self::Shared(Arc::new(block)))
            }
        }
    }

    pub(crate) fn shard(&self) -> ShardId {
        match self {
            Self::Direct(owner) => owner.shard(),
            Self::Shared(owner) => owner.shard(),
        }
    }

    pub(crate) fn block_owner(&self) -> Arc<dyn BlockOwner> {
        match self {
            Self::Direct(owner) => owner.clone(),
            Self::Shared(owner) => owner.clone(),
        }
    }

    pub(crate) fn block_admin(&self) -> Arc<dyn BlockAdmin> {
        match self {
            Self::Direct(owner) => owner.clone(),
            Self::Shared(owner) => owner.clone(),
        }
    }

    pub(crate) fn cold_stats(&self) -> Option<pool::block::ColdStats> {
        match self {
            Self::Direct(owner) => owner.cold_stats(),
            Self::Shared(owner) => owner.cold_stats(),
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Security {
    Loopback {
        writer: String,
    },
    Mtls {
        certificate_file: PathBuf,
        key_file: PathBuf,
        client_ca_file: PathBuf,
    },
}

pub(crate) fn loopback_writer(bind: SocketAddr, writer: &str) -> Result<[u8; 16]> {
    if !bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "plaintext block RPC requires a loopback bind",
        ));
    }
    identity(writer)
}

impl Security {
    pub(crate) fn resolve_paths(&mut self, base: &Path) {
        if let Self::Mtls {
            certificate_file,
            key_file,
            client_ca_file,
        } = self
        {
            for path in [certificate_file, key_file, client_ca_file] {
                if !path.is_absolute() {
                    *path = base.join(&*path);
                }
            }
        }
    }

    pub(crate) fn validate(&self, bind: SocketAddr, admin: Option<&str>) -> Result<()> {
        if let Self::Loopback { writer } = self {
            loopback_writer(bind, writer)?;
            if admin.is_some() {
                return Err(Error::InvalidArgument("Block administration requires mTLS"));
            }
        }
        if let Some(admin) = admin {
            identity(admin)?;
        }
        Ok(())
    }

    pub(crate) fn start(
        &self,
        settings: ServerConfig,
        owner: Arc<dyn BlockOwner>,
    ) -> Result<transport::ServerHandle> {
        match self {
            Self::Loopback { writer } => {
                let writer = loopback_writer(settings.bind, writer)?;
                transport::start_block(settings, owner, writer)
            }
            Self::Mtls {
                certificate_file,
                key_file,
                client_ca_file,
            } => {
                let certificate = read_pem(certificate_file)?;
                let key = read_pem(key_file)?;
                let ca = read_pem(client_ca_file)?;
                transport::start_block_tls(settings, owner, &certificate, &key, &ca)
            }
        }
    }
}

pub(crate) fn read_pem(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    const MAX_PEM_BYTES: usize = 64 * 1024;
    let mut data = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_PEM_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    if data.is_empty() || data.len() > MAX_PEM_BYTES {
        return Err(Error::InvalidArgument("invalid Block TLS credential size"));
    }
    Ok(data)
}

pub(crate) fn settings(bind: SocketAddr, token_file: &Path) -> Result<ServerConfig> {
    const MAX_TOKEN_BYTES: usize = 1026;
    let mut token = Zeroizing::new(Vec::new());
    File::open(token_file)?
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut token)?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidArgument("block RPC token file exceeds bound"));
    }
    let token = std::str::from_utf8(&token)
        .map_err(|_| Error::InvalidArgument("block RPC token must be UTF-8"))?;
    let token = token
        .strip_suffix("\r\n")
        .or_else(|| token.strip_suffix('\n'))
        .unwrap_or(token);
    let mut config = ServerConfig::loopback(bind.port(), token);
    config.bind = bind;
    config.max_stream_bytes = contracts::block::MAX_BLOCK_IO_BYTES as u64;
    Ok(config)
}

pub(crate) fn identity(text: &str) -> Result<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return Err(Error::InvalidArgument(
            "block identity must be 32 hex characters",
        ));
    }
    let mut result = [0; 16];
    for (byte, index) in result.iter_mut().zip((0..32).step_by(2)) {
        *byte = u8::from_str_radix(&text[index..index + 2], 16)
            .map_err(|_| Error::InvalidArgument("invalid block identity hex"))?;
    }
    if result == [0; 16] {
        return Err(Error::InvalidArgument("block identity must be nonzero"));
    }
    Ok(result)
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ColdSettings {
    frame_bytes: Option<usize>,
    #[serde(default)]
    adaptive: bool,
    #[serde(default = "cold_idle_seconds")]
    min_idle_seconds: u64,
}

fn cold_idle_seconds() -> u64 {
    30
}

impl ColdSettings {
    pub(crate) fn resolve(&self) -> model::Result<pool::block::ColdConfig> {
        match (self.frame_bytes, self.adaptive) {
            (Some(bytes), false) => pool::block::ColdConfig::new(bytes, self.min_idle_seconds),
            (None, true) => pool::block::ColdConfig::adaptive(self.min_idle_seconds),
            _ => Err(Error::InvalidArgument(
                "Cold config needs frame_bytes or adaptive = true",
            )),
        }
    }
}
