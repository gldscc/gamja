//! Explicit offline block provisioning and a separate durable owner endpoint.

use crate::{
    block_rpc::{self, RelocationPeer, Security, identity, read_pem},
    number, text,
};
use contracts::{
    block::{Attachment, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use pool::block::{JournalChoice, NativeBlockShard, RelocationAdmin};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fmt::Write as _,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use transport::ServerHandle;
use zeroize::Zeroizing;

mod relocation;

const USAGE: &str = "Usage:
  gamja native block serve <config.toml>
  gamja native block create-volume <config.toml> <volume-32hex> <owner-epoch> <shard-bytes>
  gamja native block attach <config.toml> <volume-32hex> <owner-epoch> <generation> <writer-32hex>
  gamja native block detach <config.toml> <volume-32hex> <owner-epoch> <generation> <writer-32hex>
  gamja native block retire <config.toml> <volume-32hex> <owner-epoch>
  gamja native block move-cow-volume <source.toml> <target.toml> <volume-32hex> <owner-epoch>
  gamja native block move-volume <source.toml> <target.toml> <volume-32hex> <owner-epoch>
  gamja native block relocate-cow <client.toml> <prepare|catch-up|finish|status|abort> <id-32hex> <volume-32hex> <owner-epoch> <generation> <writer-32hex> <target-pool-32hex>
  gamja native block reclaim <config.toml>
  gamja native block peer-writer <client-certificate.pem>

The configuration contains devices and shard. Optional journal_directory selects a sector
journal for newly created volumes and is required again when opening those volumes.
To serve, add [rpc] with bind and token_file.
[rpc.security] uses mode = \"mtls\" with certificate_file, key_file and client_ca_file,
or mode = \"loopback\" with writer restricted to a loopback bind.
Local device commands require a stopped owner. relocate-cow uses a running mTLS owner.
Volume devices must already exist.";

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const BLOCK_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    devices: Vec<PathBuf>,
    shard: u32,
    journal_directory: Option<PathBuf>,
    #[serde(default)]
    pipeline_journal: bool,
    #[serde(default)]
    coalesce_writes: bool,
    rpc: Option<Rpc>,
    cold: Option<crate::block_rpc::ColdSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rpc {
    bind: SocketAddr,
    token_file: PathBuf,
    max_connections: Option<usize>,
    max_workers: Option<usize>,
    request_timeout_seconds: Option<u64>,
    /// Fingerprint reported by `native block peer-writer` for the CSI controller certificate.
    admin_identity: Option<String>,
    relocation_target: Option<RelocationPeer>,
    security: Security,
}

impl Config {
    fn read(path: &Path) -> Result<Self> {
        let raw = bounded_file(path, MAX_CONFIG_BYTES)?;
        let raw = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("block configuration must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(raw)
            .map_err(|_| Error::InvalidArgument("invalid native block configuration"))?;
        if cfg.devices.is_empty() {
            return Err(Error::InvalidArgument(
                "block owner requires existing devices",
            ));
        }
        if let Some(cold) = &cfg.cold {
            cold.resolve(cfg.journal_choice()?)?;
        } else {
            cfg.journal_choice()?;
        }
        let canonical = path.canonicalize()?;
        let base = canonical.parent().unwrap_or(Path::new("/"));
        if let Some(directory) = &mut cfg.journal_directory {
            *directory = base.join(&*directory);
        }
        if let Some(rpc) = &mut cfg.rpc {
            rpc.security
                .validate(rpc.bind, rpc.admin_identity.as_deref())?;
            if let Some(target) = &mut rpc.relocation_target {
                target.resolve_paths(base);
                target.validate(
                    Some(&rpc.security),
                    rpc.admin_identity.as_deref(),
                    rpc.max_workers.unwrap_or(2),
                )?;
            }
        }
        Ok(cfg)
    }

    fn open(&self) -> Result<(pool::Pool, NativeBlockShard)> {
        let journal = self.journal_choice()?;
        let pool = pool::Pool::open(&self.devices, volume::Limits::default())?;
        let shard = pool.block_owner(ShardId(self.shard), journal)?;
        Ok((pool, shard))
    }

    fn journal_choice(&self) -> Result<JournalChoice<'_>> {
        JournalChoice::select(self.journal_directory.as_deref(), self.pipeline_journal)
    }
}

impl Rpc {
    fn start(
        &self,
        owner: Arc<NativeBlockShard>,
    ) -> Result<(ServerHandle, Option<Arc<RelocationAdmin>>)> {
        let mut settings = crate::block_rpc::settings(self.bind, &self.token_file)?;
        if let Some(max) = self.max_connections {
            settings.max_connections = max;
        }
        if let Some(max) = self.max_workers {
            settings.max_workers = max;
        }
        if let Some(seconds) = self.request_timeout_seconds {
            settings.request_timeout = Duration::from_secs(seconds);
        }
        if let Some(target) = &self.relocation_target {
            target.validate(
                Some(&self.security),
                self.admin_identity.as_deref(),
                settings.max_workers,
            )?;
        }
        let source_admin = block_rpc::configure_admin(
            &mut settings,
            &owner,
            self.admin_identity.as_deref(),
            self.relocation_target.as_ref(),
        )?;
        let server = self.security.start(settings, owner)?;
        Ok((server, source_admin))
    }
}

pub(super) fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{USAGE}"),
        [cmd] if cmd == "--help" || cmd == "help" => println!("{USAGE}"),
        [cmd, config] if cmd == "serve" => serve(Config::read(Path::new(config))?)?,
        [cmd, config] if cmd == "reclaim" => {
            let (_pool, owner) = Config::read(Path::new(config))?.open()?;
            println!("{}", owner.reclaim_sector_segments()?);
        }
        [cmd, config, volume, epoch, bytes] if cmd == "create-volume" => {
            let volume = VolumeId(identity(text(volume)?)?);
            let epoch = OwnerEpoch(number(epoch)?);
            let bytes = number(bytes)?;
            let (_pool, owner) = Config::read(Path::new(config))?.open()?;
            owner.create_volume(volume, epoch, bytes)?;
        }
        [cmd, config, volume, epoch, generation, writer] if cmd == "attach" || cmd == "detach" => {
            let volume = VolumeId(identity(text(volume)?)?);
            let epoch = OwnerEpoch(number(epoch)?);
            let attachment = Attachment {
                generation: number(generation)?,
                writer: identity(text(writer)?)?,
            };
            let (_pool, owner) = Config::read(Path::new(config))?.open()?;
            if cmd == "attach" {
                owner.attach(volume, epoch, attachment)?;
            } else {
                owner.detach(volume, epoch, attachment)?;
            }
        }
        [cmd, config, volume, epoch] if cmd == "retire" => {
            let volume = VolumeId(identity(text(volume)?)?);
            let epoch = OwnerEpoch(number(epoch)?);
            let (_pool, owner) = Config::read(Path::new(config))?.open()?;
            owner.retire_volume(volume, epoch)?;
        }
        [cmd, source, target, volume, epoch]
            if cmd == "move-volume" || cmd == "move-cow-volume" =>
        {
            let volume = VolumeId(identity(text(volume)?)?);
            let epoch = OwnerEpoch(number(epoch)?);
            let source = Config::read(Path::new(source))?;
            let target = Config::read(Path::new(target))?;
            if cmd == "move-cow-volume"
                && (!matches!(source.journal_choice()?, JournalChoice::Direct)
                    || !matches!(target.journal_choice()?, JournalChoice::Direct))
            {
                return Err(Error::InvalidArgument(
                    "move-cow-volume requires COW configurations",
                ));
            }
            let successor = move_between(source, target, volume, epoch, None, None)?;
            println!("{}", successor.0);
        }
        [cmd, certificate] if cmd == "peer-writer" => {
            let certificate = read_pem(Path::new(certificate))?;
            let mut hex = String::with_capacity(32);
            for byte in transport::peer_writer_identity(&certificate)? {
                write!(hex, "{byte:02x}").expect("format into String");
            }
            println!("{hex}");
        }
        [cmd, config, request @ ..] if cmd == "relocate-cow" => {
            relocation::command(Path::new(config), request)?;
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}

fn serve(config: Config) -> Result<()> {
    let rpc = config.rpc.as_ref().ok_or(Error::InvalidArgument(
        "block serving requires rpc configuration",
    ))?;
    let (pool, mut owner) = config.open()?;
    if let Some(cold) = &config.cold {
        if rpc.max_workers.is_some_and(|workers| workers < 2) {
            return Err(Error::InvalidArgument(
                "Cold Block storage requires at least two RPC workers",
            ));
        }
        owner = owner.with_cold_storage(cold.resolve(config.journal_choice()?)?)?;
    }
    if config.coalesce_writes {
        owner = owner.with_cross_volume_coalescing();
    }
    if rpc.max_workers.is_none_or(|workers| workers >= 2) {
        owner = owner.with_standalone_attachment_recovery();
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let (server, source_admin) = rpc.start(Arc::new(owner))?;
        println!("Block owner shard {} listening on {}", config.shard, server.address());
        let mut poll = tokio::time::interval(Duration::from_secs(1));
        let signal = loop {
            tokio::select! {
                _ = term.recv() => break Ok(()),
                result = tokio::signal::ctrl_c() => break result.map_err(Error::Io),
                _ = poll.tick() => {
                    if let Some(admin) = &source_admin {
                        admin.expire_idle();
                    }
                    if server.is_finished() {
                        break Err(Error::ResourceExhausted("block owner listener stopped unexpectedly".into()));
                    }
                }
            }
        };
        let deadline = Instant::now() + BLOCK_DRAIN_TIMEOUT;
        if let Some(source) = &source_admin {
            source.begin_drain();
        }
        let stopped = server.shutdown();
        let relocation = match source_admin {
            Some(source) => block_rpc::quiesce_relocation(&source, deadline).await,
            None => Ok(()),
        };
        if std::env::var_os("GAMJA_IO_BLOCK_COMMIT_SUMMARY").is_some_and(|value| value == "1") {
            let commit = pool.raw_store().telemetry().commit;
            eprintln!(
                "block_owner_commit_summary shard={} device_commits={} root_publishes={} witness_pairs={} write_calls={} write_completed_bytes={} flush_calls={}",
                config.shard,
                commit.device_commit.count,
                commit.root_publish.count,
                commit.witness_b.count,
                commit.io.write_calls,
                commit.io.write_completed_bytes,
                commit.io.flush_calls,
            );
        }
        let drained = pool.drain(deadline.saturating_duration_since(Instant::now()));
        signal.and(stopped).and(relocation).and(drained.map(|_| ()))?;
        if Instant::now() > deadline {
            return Err(Error::ResourceExhausted("Block owner drain deadline exceeded".into()));
        }
        Ok(())
    })
}

pub(super) fn move_planned(
    source: &Path,
    target: &Path,
    shard: ShardId,
    volume: VolumeId,
    epoch: OwnerEpoch,
    pools: [[u8; 16]; 2],
    backing: Option<[&BTreeSet<String>; 2]>,
) -> Result<OwnerEpoch> {
    let source = Config::read(source)?;
    let target = Config::read(target)?;
    if source.shard != shard.0 || target.shard != shard.0 {
        return Err(Error::Conflict(
            "Block move does not match the planned shard".into(),
        ));
    }
    move_between(source, target, volume, epoch, Some(pools), backing)
}

pub(super) fn provision_planned(
    config: &Path,
    shard: ShardId,
    volume: VolumeId,
    epoch: OwnerEpoch,
    pool_id: [u8; 16],
    bytes: u64,
) -> Result<()> {
    let config = Config::read(config)?;
    if config.shard != shard.0 {
        return Err(Error::Conflict(
            "Block config does not match the planned shard".into(),
        ));
    }
    let (pool, owner) = config.open()?;
    if pool.id() != pool_id {
        return Err(Error::Conflict(
            "Block config does not match the planned Pool".into(),
        ));
    }
    owner.create_volume(volume, epoch, bytes)
}

fn move_between(
    source: Config,
    target: Config,
    volume: VolumeId,
    epoch: OwnerEpoch,
    expected: Option<[[u8; 16]; 2]>,
    backing: Option<[&BTreeSet<String>; 2]>,
) -> Result<OwnerEpoch> {
    if source.shard != target.shard {
        return Err(Error::InvalidArgument(
            "block move requires the same shard ID",
        ));
    }
    let source_journal = source.journal_choice()?;
    let target_journal = target.journal_choice()?;
    let [source_backing, target_backing] = backing.map_or([None; 2], |devices| devices.map(Some));
    let source_pool = pool::Pool::open_for_store_move(
        &source.devices,
        volume::Limits::default(),
        source_backing,
    )?;
    let target_pool = pool::Pool::open_for_store_move(
        &target.devices,
        volume::Limits::default(),
        target_backing,
    )?;
    if expected.is_some_and(|ids| ids != [source_pool.id(), target_pool.id()]) {
        return Err(Error::Conflict(
            "Block move does not match the planned Pools".into(),
        ));
    }
    let source = source_pool.block_owner(ShardId(source.shard), source_journal)?;
    let target = target_pool.block_owner(ShardId(target.shard), target_journal)?;
    source.move_volume_to(&target, volume, epoch)
}

fn bounded_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut data)?;
    if data.is_empty() || data.len() > max {
        return Err(Error::InvalidArgument(
            "invalid block configuration or credential file size",
        ));
    }
    Ok(data)
}

#[cfg(test)]
mod tests;
