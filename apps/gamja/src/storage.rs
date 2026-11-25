//! Offline local storage maintenance and block volume provisioning commands (`gamja storage ...`).
//!
//! Operates directly on stopped local `pool` / `volume` storage images or approved Linux block
//! devices (exclusive ownership lock prevents concurrent mutation of a running `gamja-agent`).
//! Contains ZERO protocol gateway or UI dependencies.

use crate::{HARD_CUT_SERVE_ERROR, decode_hex, encode_hex, number, text};
use contracts::{
    agent::{AgentAdmin, DeviceOpRequest},
    block::{Attachment, BlockAdmin, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use serde::Deserialize;
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use volume::{
    Limits,
    device::{DeviceProbe, inspect_device},
    format::transition::Phase,
};

const MAX_CONFIG_BYTES: usize = 256 * 1024;

const USAGE: &str = "Usage:
  gamja storage create-image <NEW-image> <capacity-bytes> [--approval-directory <DIR>]
  gamja storage format-device <Linux-block-device> --approval-directory <DIR> --destroy-existing-data [--require-blank-device]
  gamja storage inspect-devices <config.toml>
  gamja storage inspect-stripes <config.toml>
  gamja storage info <config.toml>
  gamja storage gc-offline <config.toml> [max-mark-pages] [relocate-below-percent]
  gamja storage gc-physical <config.toml> [--repack-index]
  gamja storage join-image <config.toml> <NEW-image> <capacity-bytes>
  gamja storage join-device <config.toml> <Linux-block-device> --destroy-existing-data
  gamja storage grow-image <config.toml> <device-id> <capacity-bytes>
  gamja storage grow-device <config.toml> <device-id>
  gamja storage replace-device <config.toml> <device-id> <approved-target> [new-image-capacity]
  gamja storage remove-device <config.toml> <device-id>
  gamja storage block <create-volume|attach|detach|retire|move-volume|peer-writer> ...";

#[derive(Debug, Default, Deserialize)]
struct OfflineConfig {
    #[serde(default)]
    devices: Vec<PathBuf>,
    #[serde(default)]
    approval_directory: Option<PathBuf>,
    #[serde(default)]
    expected_pool_id: Option<String>,
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
    #[serde(default)]
    console: Option<OfflineConsoleSection>,
    #[serde(default)]
    limits: Option<OfflineLimits>,
    #[serde(default)]
    replication: Option<OfflineReplication>,
    #[serde(default)]
    shard: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct OfflineConsoleSection {
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct OfflineLimits {
    memory_bytes: Option<usize>,
    max_transfer_bytes: Option<usize>,
    max_write_waiters: Option<usize>,
    max_write_operations: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct OfflineReplication {
    #[serde(default)]
    shard_directory: Option<PathBuf>,
}

impl OfflineConfig {
    fn read(path: &Path) -> Result<Self> {
        let raw = read_bounded(path, MAX_CONFIG_BYTES)?;
        let raw = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("storage configuration must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(raw)
            .map_err(|_| Error::InvalidArgument("invalid storage TOML configuration"))?;
        if cfg.devices.is_empty() || cfg.devices.len() > 32 {
            return Err(Error::InvalidArgument(
                "storage configuration requires 1..=32 devices",
            ));
        }
        let canonical = path.canonicalize()?;
        let base = canonical.parent().unwrap_or(Path::new("/"));
        for dev in &mut cfg.devices {
            *dev = resolve_path(base, dev);
        }
        if let Some(dir) = &mut cfg.approval_directory {
            *dir = resolve_path(base, dir);
        }
        for cand in &mut cfg.join_candidates {
            *cand = resolve_path(base, cand);
        }
        if let Some(console) = &mut cfg.console {
            for cand in &mut console.join_candidates {
                *cand = resolve_path(base, cand);
            }
        }
        if let Some(repl) = &mut cfg.replication
            && let Some(dir) = &mut repl.shard_directory
        {
            *dir = resolve_path(base, dir);
        }
        Ok(cfg)
    }

    fn all_join_candidates(&self) -> Vec<PathBuf> {
        let mut out = self.join_candidates.clone();
        if let Some(console) = &self.console {
            for c in &console.join_candidates {
                if !out.contains(c) {
                    out.push(c.clone());
                }
            }
        }
        out
    }

    fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(|hex| decode_hex::<16>(hex, "expected_pool_id must be 32 hex chars"))
            .transpose()
    }

    fn limits(&self) -> Result<Limits> {
        let mut l = Limits::default();
        if let Some(cfg) = &self.limits {
            if let Some(v) = cfg.memory_bytes {
                l.memory_bytes = v;
            }
            if let Some(v) = cfg.max_transfer_bytes {
                l.max_transfer_bytes = v;
            }
            if let Some(v) = cfg.max_write_waiters {
                l.max_write_waiters = v;
            }
            if let Some(v) = cfg.max_write_operations {
                l.max_write_operations = v;
            }
        }
        l.validate()?;
        Ok(l)
    }

    fn open_offline(&self) -> Result<pool::OfflinePool> {
        let pool = pool::OfflinePool::open(
            &self.devices,
            self.approval_directory.as_deref(),
            self.limits()?,
        )?;
        if let Some(expected) = self.expected_group()?
            && pool.id() != expected
        {
            return Err(Error::Conflict(
                "opened Pool identity does not match expected_pool_id".into(),
            ));
        }
        Ok(pool)
    }

    fn open_physical(&self) -> Result<pool::OfflinePool> {
        let pool = pool::OfflinePool::open_for_physical_maintenance(
            &self.devices,
            self.approval_directory.as_deref(),
            self.limits()?,
        )?;
        if let Some(expected) = self.expected_group()?
            && pool.id() != expected
        {
            return Err(Error::Conflict(
                "opened Pool identity does not match expected_pool_id".into(),
            ));
        }
        Ok(pool)
    }
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut raw = Vec::new();
    file.by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(Error::InvalidArgument("file exceeds maximum size"));
    }
    Ok(raw)
}

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "block" => run_block(rest),
        [cmd, path, capacity] if cmd == "create-image" => {
            let pool =
                pool::Pool::create_image(Path::new(path), number(capacity)?, Limits::default())?;
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, path, capacity, flag, approval_dir]
            if cmd == "create-image" && flag == "--approval-directory" =>
        {
            let pool = pool::Pool::create_image_with_approval(
                Path::new(path),
                number(capacity)?,
                Some(Path::new(approval_dir)),
                Limits::default(),
            )?;
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, path, rest @ ..] if cmd == "format-device" && !rest.is_empty() => {
            let (approval_dir, require_blank) = parse_format_device(rest)?;
            let pool = if require_blank {
                pool::Pool::format_device_if_blank(
                    Path::new(path),
                    approval_dir,
                    Limits::default(),
                )?
            } else {
                pool::Pool::format_device(Path::new(path), approval_dir, Limits::default())?
            };
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, config] if cmd == "inspect-devices" => {
            println!("{}", inspect_devices(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "inspect-stripes" => {
            println!("{}", inspect_stripes(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "info" => {
            let cfg = OfflineConfig::read(Path::new(config))?;
            let pool = cfg.open_offline()?;
            println!("{:?}", pool.stats()?);
            let backing = serde_json::to_string(&pool.raw_store().stable_backing_ids()?)
                .map_err(|e| Error::Backend(Box::new(e)))?;
            println!("kernel_backing_devices={backing}");
            Ok(())
        }
        [cmd, config, rest @ ..] if (cmd == "gc-offline" || cmd == "gc") && rest.len() <= 2 => {
            let mut options = pool::gc::Options::default();
            if let Some(pages) = rest.first() {
                options.max_mark_pages = number(pages)?;
            }
            if let Some(percent) = rest.get(1) {
                options.relocate_below_percent = number(percent)?;
            }
            let cfg = OfflineConfig::read(Path::new(config))?;
            println!(
                "{:?}",
                pool::Pool::collect_offline(
                    &cfg.devices,
                    cfg.approval_directory.as_deref(),
                    cfg.limits()?,
                    options,
                    Duration::from_secs(60),
                )?
            );
            Ok(())
        }
        [cmd, config] if cmd == "gc-physical" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("{:?}", pool::gc::sweep_indexed(&pool)?);
            Ok(())
        }
        [cmd, config, option] if cmd == "gc-physical" && option == "--repack-index" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("{:?}", pool::gc::repack_indexed(&pool)?);
            Ok(())
        }
        [cmd, config, path, capacity] if cmd == "join-image" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!(
                "device={}",
                pool.join_image(Path::new(path), number(capacity)?)?
            );
            Ok(())
        }
        [cmd, config, path, confirm]
            if cmd == "join-device" && confirm == "--destroy-existing-data" =>
        {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("device={}", pool.join_device(Path::new(path))?);
            Ok(())
        }
        [cmd, config, device, capacity] if cmd == "grow-image" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!(
                "capacity={}",
                pool.grow_image(number(device)?, number(capacity)?)?
            );
            Ok(())
        }
        [cmd, config, device] if cmd == "grow-device" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("capacity={}", pool.grow_device(number(device)?)?);
            Ok(())
        }
        [cmd, _config, device, candidate, rest @ ..]
            if cmd == "replace-device" && rest.len() <= 1 =>
        {
            let device: u32 = number(device)?;
            let candidate: usize = number(candidate)?;
            let capacity_bytes: Option<u64> = rest.first().map(number).transpose()?;
            dispatch_live_device_op(DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes,
            })
        }
        [cmd, _config, device] if cmd == "remove-device" => {
            let device: u32 = number(device)?;
            dispatch_live_device_op(DeviceOpRequest::Remove { device })
        }
        _ => Err(Error::InvalidArgument(USAGE)),
    }
}

fn dispatch_live_device_op(request: DeviceOpRequest) -> Result<()> {
    let agent_addr = std::env::var("GAMJA_AGENT").ok();
    if let Some(raw_addr) = agent_addr.filter(|s| !s.trim().is_empty()) {
        let addr = raw_addr
            .trim()
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT socket address"))?;
        let client = if let Ok(dir) =
            std::env::var("GAMJA_TLS_DIR").or_else(|_| std::env::var("GAMJA_PKI_DIR"))
            && !dir.trim().is_empty()
        {
            let d = PathBuf::from(dir.trim());
            let ca = std::fs::read(d.join("ca.crt"))?;
            let cert = std::fs::read(d.join("tls.crt"))?;
            let key = std::fs::read(d.join("tls.key"))?;
            let cfg = match std::env::var("GAMJA_AGENT_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
            {
                Some(tok) => transport::ClientConfig::new(addr, &tok),
                None => transport::ClientConfig::mtls(addr),
            };
            transport::AgentClient::with_tls(cfg, &ca, &cert, &key)?
        } else {
            let tok = std::env::var("GAMJA_AGENT_TOKEN").map_err(|_| {
                Error::InvalidArgument(
                    "replace-device/remove-device over loopback GAMJA_AGENT requires GAMJA_AGENT_TOKEN",
                )
            })?;
            transport::AgentClient::with_config(transport::ClientConfig::new(addr, &tok))?
        };
        let outcome = client.device_op(request)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome).map_err(|e| Error::Backend(Box::new(e)))?
        );
        return Ok(());
    }
    Err(Error::InvalidArgument(
        "live device replacement/removal requires GAMJA_AGENT=<host:port> (or execute via gamja-controller / gamja-console)",
    ))
}

fn parse_format_device(rest: &[OsString]) -> Result<(&Path, bool)> {
    let mut approval_dir: Option<&Path> = None;
    let mut destroy = false;
    let mut require_blank = false;
    let mut index = 0;
    while index < rest.len() {
        match text(&rest[index])? {
            "--approval-directory" => {
                if approval_dir.is_some() || index + 1 >= rest.len() {
                    return Err(Error::InvalidArgument(USAGE));
                }
                approval_dir = Some(Path::new(&rest[index + 1]));
                index += 2;
            }
            "--destroy-existing-data" => {
                if destroy {
                    return Err(Error::InvalidArgument(USAGE));
                }
                destroy = true;
                index += 1;
            }
            "--require-blank-device" => {
                if require_blank {
                    return Err(Error::InvalidArgument(USAGE));
                }
                require_blank = true;
                index += 1;
            }
            _ => return Err(Error::InvalidArgument(USAGE)),
        }
    }
    let approval_dir = approval_dir.ok_or(Error::InvalidArgument(
        "format-device requires --approval-directory <DIR>",
    ))?;
    if !destroy {
        return Err(Error::InvalidArgument(USAGE));
    }
    Ok((approval_dir, require_blank))
}

fn classify_candidate(path: &Path, group: Option<[u8; 16]>) -> &'static str {
    match inspect_device(path) {
        Ok(DeviceProbe::Missing) => "new_image_path",
        Ok(DeviceProbe::Header(header)) => {
            if group.is_some_and(|id| id != header.group) {
                "foreign_pool"
            } else {
                "matching_member"
            }
        }
        Ok(DeviceProbe::Transition(Phase::RetiredSource)) => "retired",
        Ok(DeviceProbe::Transition(_)) => "pending_transfer",
        Ok(DeviceProbe::Nonblank) => "nonblank",
        Ok(DeviceProbe::Unverified { raw: true }) => "unverified_device",
        Ok(DeviceProbe::Unverified { raw: false }) => "unverified_image",
        Ok(DeviceProbe::Unsupported) | Err(_) => "unavailable",
    }
}

pub fn inspect_devices(config_path: &Path) -> Result<String> {
    let cfg = OfflineConfig::read(config_path)?;
    let expected = cfg.expected_group()?;
    let mut discovered_group = expected;
    let mut resolved = Vec::new();
    for path in &cfg.devices {
        if let Ok(DeviceProbe::Header(hdr)) = inspect_device(path) {
            if discovered_group.is_none() {
                discovered_group = Some(hdr.group);
            }
            if discovered_group == Some(hdr.group) {
                resolved.push(path.clone());
            }
        }
    }
    let mut all_paths = cfg.devices.clone();
    for cand in cfg.all_join_candidates() {
        if !all_paths.contains(&cand) {
            all_paths.push(cand);
        }
    }
    let candidates: Vec<_> = all_paths
        .iter()
        .map(|path| {
            serde_json::json!({
                "path": path.to_string_lossy(),
                "state": classify_candidate(path, discovered_group),
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "pool_id": discovered_group.map(|id| encode_hex(&id)),
        "resolved_members": if resolved.is_empty() { None } else { Some(&resolved) },
        "candidates": candidates,
        "unapproved_devices": discover_linux_devices(&all_paths),
    }))
    .map_err(|e| Error::Backend(Box::new(e)))
}

fn discover_linux_devices(known: &[PathBuf]) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let known_set: std::collections::BTreeSet<_> = known
            .iter()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect();
        let Ok(devices) = std::fs::read_dir("/sys/block") else {
            return Vec::new();
        };
        let mut paths: Vec<_> = devices
            .flatten()
            .filter(|entry| entry.path().join("device").exists())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| {
                name.len() <= 249
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
            .map(|name| format!("/dev/{name}"))
            .filter(|path| !known_set.contains(Path::new(path)))
            .take(32)
            .collect();
        paths.sort_unstable();
        paths
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = known;
        Vec::new()
    }
}

pub fn inspect_stripes(config_path: &Path) -> Result<String> {
    let cfg = OfflineConfig::read(config_path)?;
    let offline = cfg.open_offline()?;
    let state = pool::replication::ReplState::new(offline.raw_store());
    let meta = state.load_meta()?;
    let mut stripes = Vec::new();
    let mut cursor = None;
    while stripes.len() < 4096 {
        let page = state.list_stripe_manifests(cursor, 256)?;
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(|m| m.segment);
        stripes.extend(page);
        if stripes.len() % 256 != 0 {
            break;
        }
    }
    let (local_shards, local_shard_bytes) = cfg
        .replication
        .as_ref()
        .and_then(|r| r.shard_directory.as_deref())
        .map(inspect_shard_directory)
        .transpose()?
        .unwrap_or((0, 0));
    let summary = serde_json::json!({
        "group": encode_hex(&offline.id()),
        "meta": meta,
        "stripe_count": stripes.len(),
        "local_shards": local_shards,
        "local_shard_bytes": local_shard_bytes,
        "stripes": stripes,
    });
    serde_json::to_string_pretty(&summary).map_err(|e| Error::Backend(Box::new(e)))
}

fn inspect_shard_directory(root: &Path) -> Result<(u64, u64)> {
    const SHARD_HEADER_BYTES: u64 = 4096;
    if !root.is_dir() {
        return Ok((0, 0));
    }
    let mut count = 0u64;
    let mut bytes = 0u64;
    for bucket in std::fs::read_dir(root)? {
        let bucket = bucket?;
        if !bucket.file_type()?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(bucket.path())? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(".shard")
                && !name.starts_with(".tmp-")
            {
                let len = entry.metadata()?.len();
                if len >= SHARD_HEADER_BYTES {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(len - SHARD_HEADER_BYTES);
                }
            }
        }
    }
    Ok((count, bytes))
}

fn run_block(args: &[OsString]) -> Result<()> {
    match args {
        [cmd, ..] if cmd == "serve" => Err(Error::InvalidArgument(HARD_CUT_SERVE_ERROR)),
        [cmd, config, volume, epoch, bytes] if cmd == "create-volume" => {
            let cfg = OfflineConfig::read(Path::new(config))?;
            let shard_id = ShardId(cfg.shard.unwrap_or(1));
            let volume = VolumeId(decode_hex::<16>(text(volume)?, "invalid 32-hex volume ID")?);
            let epoch = OwnerEpoch(number(epoch)?);
            let size: u64 = number(bytes)?;
            let pool = cfg.open_offline()?;
            pool.block_owner(shard_id).create(volume, epoch, size)
        }
        [cmd, config, volume, epoch, generation, writer] if cmd == "attach" || cmd == "detach" => {
            let cfg = OfflineConfig::read(Path::new(config))?;
            let shard_id = ShardId(cfg.shard.unwrap_or(1));
            let volume = VolumeId(decode_hex::<16>(text(volume)?, "invalid 32-hex volume ID")?);
            let epoch = OwnerEpoch(number(epoch)?);
            let attachment = Attachment {
                generation: number(generation)?,
                writer: decode_hex::<16>(text(writer)?, "invalid 32-hex writer ID")?,
            };
            let pool = cfg.open_offline()?;
            let owner = pool.block_owner(shard_id);
            if cmd == "attach" {
                owner.grant(volume, epoch, attachment)
            } else {
                owner.revoke(volume, epoch, attachment)
            }
        }
        [cmd, config, volume, epoch] if cmd == "retire" => {
            let cfg = OfflineConfig::read(Path::new(config))?;
            let shard_id = ShardId(cfg.shard.unwrap_or(1));
            let volume = VolumeId(decode_hex::<16>(text(volume)?, "invalid 32-hex volume ID")?);
            let epoch = OwnerEpoch(number(epoch)?);
            let pool = cfg.open_offline()?;
            pool.block_owner(shard_id).retire_volume(volume, epoch)
        }
        [cmd, certificate] if cmd == "peer-writer" => {
            let cert = read_bounded(Path::new(certificate), 128 * 1024)?;
            let id = transport::peer_writer_identity(&cert)?;
            println!("{}", encode_hex(&id));
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja storage block <create-volume|attach|detach|retire|peer-writer> ...",
        )),
    }
}
