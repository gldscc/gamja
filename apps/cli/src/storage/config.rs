//! Local device-probe configuration loader (`gamja storage inspect-devices <config.toml>`).

use crate::decode_hex;
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceConfig {
    #[serde(default)]
    pub(super) devices: Vec<PathBuf>,
    #[serde(default)]
    expected_pool_id: Option<String>,
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
    #[serde(default)]
    console: Option<DeviceConsoleSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceConsoleSection {
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
}

impl DeviceConfig {
    pub(super) fn read(path: &Path) -> Result<Self> {
        let raw = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        let mut cfg: Self = toml::from_str(&raw)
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
        for cand in &mut cfg.join_candidates {
            *cand = resolve_path(base, cand);
        }
        if let Some(console) = &mut cfg.console {
            for cand in &mut console.join_candidates {
                *cand = resolve_path(base, cand);
            }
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
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_config_denies_unknown_fields() {
        let valid: DeviceConfig = toml::from_str(
            r#"
devices = ["disk0.img"]
join_candidates = ["disk1.img"]
"#,
        )
        .unwrap();
        assert_eq!(valid.devices, vec![PathBuf::from("disk0.img")]);
        assert!(toml::from_str::<DeviceConfig>("devices = [\"disk0.img\"]\nextra = 1\n").is_err());
    }
}
