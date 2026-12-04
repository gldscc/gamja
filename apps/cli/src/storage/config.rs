//! Offline local storage configuration loader (`gamja storage ...`).

use crate::decode_hex;
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use volume::Limits;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OfflineConfig {
    #[serde(default)]
    pub(super) devices: Vec<PathBuf>,
    #[serde(default)]
    pub(super) approval_directory: Option<PathBuf>,
    #[serde(default)]
    expected_pool_id: Option<String>,
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
    #[serde(default)]
    console: Option<OfflineConsoleSection>,
    #[serde(default)]
    limits: Option<OfflineLimits>,
    #[serde(default)]
    pub(super) replication: Option<OfflineReplication>,
    #[serde(default)]
    pub(super) shard: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineConsoleSection {
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineLimits {
    memory_bytes: Option<usize>,
    max_transfer_bytes: Option<usize>,
    max_write_waiters: Option<usize>,
    max_write_operations: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OfflineReplication {
    #[serde(default)]
    pub(super) shard_directory: Option<PathBuf>,
}

impl OfflineConfig {
    pub(super) fn read(path: &Path) -> Result<Self> {
        let raw = read_bounded(path, MAX_CONFIG_BYTES)?;
        let raw = std::str::from_utf8(&raw)
            .map_err(|e| Error::invalid_input("storage configuration must be UTF-8", e))?;
        let mut cfg: Self = toml::from_str(raw)
            .map_err(|e| Error::invalid_input("invalid storage TOML configuration", e))?;
        if cfg.devices.is_empty() || cfg.devices.len() > 32 {
            return Err(Error::InvalidArgument(
                "storage configuration requires 1..=32 devices".into(),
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

    pub(super) fn all_join_candidates(&self) -> Vec<PathBuf> {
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

    pub(super) fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(|hex| decode_hex::<16>(hex, "expected_pool_id must be 32 hex chars"))
            .transpose()
    }

    pub(super) fn limits(&self) -> Result<Limits> {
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

    pub(super) fn open_offline(&self) -> Result<pool::OfflinePool> {
        let pool = pool::OfflinePool::open(
            &self.devices,
            self.approval_directory.as_deref(),
            self.limits()?,
        )?;
        self.verify_expected_pool(pool)
    }

    pub(super) fn open_physical(&self) -> Result<pool::OfflinePool> {
        let pool = pool::OfflinePool::open_for_physical_maintenance(
            &self.devices,
            self.approval_directory.as_deref(),
            self.limits()?,
        )?;
        self.verify_expected_pool(pool)
    }

    fn verify_expected_pool(&self, pool: pool::OfflinePool) -> Result<pool::OfflinePool> {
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

pub(super) fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut raw = Vec::new();
    file.by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(Error::InvalidArgument("file exceeds maximum size".into()));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_config_denies_unknown_fields() {
        let valid: OfflineConfig = toml::from_str(
            r#"
devices = ["disk0.img"]
[limits]
memory_bytes = 67108864
"#,
        )
        .unwrap();
        assert_eq!(valid.devices, vec![PathBuf::from("disk0.img")]);

        assert!(toml::from_str::<OfflineConfig>("devices = [\"disk0.img\"]\nextra = 1\n").is_err());
        assert!(
            toml::from_str::<OfflineConfig>(
                "devices = [\"disk0.img\"]\n[limits]\nbogus_limit = 1\n"
            )
            .is_err()
        );
    }
}
