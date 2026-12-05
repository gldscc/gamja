//! Validation invariants for `gamja-agent` subsystem settings.

use super::{BlockConfig, ClusterConfig, EcSettings, GcSettings, NfsRootConfig, StorageSettings};
use crate::config::{domains::validate_storage_placement, helpers::parse_hex16};
use model::{Error, Result};
use std::net::IpAddr;

impl EcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.auto_seal_interval_secs > 86_400
            || !(1..=4096).contains(&self.auto_seal_bandwidth_mib_s)
            || self.orphan_grace_secs > 86_400
            || self.orphan_scrub_interval_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent Tier 2 EC auto-seal or orphan GC settings".into(),
            ));
        }
        Ok(())
    }
}

impl GcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.interval_secs > 86_400
            || !(1..=4096).contains(&self.bandwidth_mib_s)
            || !(1..=86_400).contains(&self.snapshot_pin_ttl_secs)
            || self.high_pressure_pin_ttl_secs == 0
            || self.high_pressure_pin_ttl_secs > self.snapshot_pin_ttl_secs
            || self.scrub_interval_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent online GC or scrub settings".into(),
            ));
        }
        Ok(())
    }
}

impl StorageSettings {
    pub fn validate(&self) -> Result<()> {
        if self.nvme_shards_per_disk == 0
            || self.nvme_shards_per_disk > 64
            || self.ssd_shards_per_disk == 0
            || self.ssd_shards_per_disk > 64
        {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be within 1..=64".into(),
            ));
        }
        validate_storage_placement(self.zone.as_deref(), self.primary_affinity)?;
        self.zero_knob_overrides().validate()
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if self.controller_seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "cluster.controller_seeds must not be empty".into(),
            ));
        }
        if !self.pki_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "cluster.pki_dir must be an absolute path".into(),
            ));
        }
        for ip in &self.ip_addrs {
            ip.parse::<IpAddr>()
                .map_err(|e| Error::invalid_input("invalid IP in cluster.ip_addrs", e))?;
        }
        Ok(())
    }
}

impl NfsRootConfig {
    pub fn validate(&self) -> Result<()> {
        if self.dataset == u64::MAX || self.root_mode.is_some_and(|m| m > 0o7777) {
            return Err(Error::InvalidArgument("invalid nfs_root settings".into()));
        }
        Ok(())
    }
}

impl BlockConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(writer) = &self.local_writer {
            parse_hex16(writer)?;
        }
        if let Some(admin) = &self.admin_identity {
            parse_hex16(admin)?;
        }
        if let Some(cold) = &self.cold {
            cold.resolve()?;
        }
        Ok(())
    }
}
