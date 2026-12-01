//! Offline device inspection, stripe inspection, live device ops, and block owner maintenance.

use super::{
    USAGE,
    config::{OfflineConfig, read_bounded},
};
use crate::{
    HARD_CUT_SERVE_ERROR, decode_hex, encode_hex, number,
    output::{env_non_empty, to_pretty_json},
    read_tls_dir, text,
};
use contracts::{
    agent::{AgentAdmin, DeviceOpRequest},
    block::{Attachment, BlockAdmin, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use volume::{
    device::{DeviceProbe, inspect_device},
    format::transition::Phase,
};

pub(super) fn dispatch_live_device_op(request: DeviceOpRequest) -> Result<()> {
    if let Some(raw_addr) = env_non_empty("GAMJA_AGENT") {
        let addr = raw_addr
            .parse()
            .map_err(|e| Error::invalid_input("invalid GAMJA_AGENT socket address", e))?;
        let client = if let Some(dir) =
            env_non_empty("GAMJA_TLS_DIR").or_else(|| env_non_empty("GAMJA_PKI_DIR"))
        {
            let (ca, cert, key) = read_tls_dir(Path::new(&dir))?;
            let cfg = match env_non_empty("GAMJA_AGENT_TOKEN") {
                Some(tok) => transport::ClientConfig::new(addr, &tok),
                None => transport::ClientConfig::mtls(addr),
            };
            transport::AgentClient::with_tls(cfg, &ca, &cert, &key)?
        } else {
            let tok = env_non_empty("GAMJA_AGENT_TOKEN").ok_or(Error::InvalidArgument(
                "replace-device/remove-device over loopback GAMJA_AGENT requires GAMJA_AGENT_TOKEN",
            ))?;
            transport::AgentClient::with_config(transport::ClientConfig::new(addr, &tok))?
        };
        let outcome = client.device_op(request)?;
        println!("{}", to_pretty_json(&outcome)?);
        return Ok(());
    }
    Err(Error::InvalidArgument(
        "live device replacement/removal requires GAMJA_AGENT=<host:port> (or execute via gamja-controller / gamja-console)",
    ))
}

pub(super) fn parse_format_device(rest: &[OsString]) -> Result<(&Path, bool)> {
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

/// Inspect configured pool member devices and join candidates, returning a JSON report.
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
    to_pretty_json(&serde_json::json!({
        "pool_id": discovered_group.map(|id| encode_hex(&id)),
        "resolved_members": if resolved.is_empty() { None } else { Some(&resolved) },
        "candidates": candidates,
        "unapproved_devices": discover_linux_devices(&all_paths),
    }))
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

/// Inspect replication stripe manifests and local shard directories, returning a JSON report.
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
    to_pretty_json(&summary)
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

pub(super) fn run_block(args: &[OsString]) -> Result<()> {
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
