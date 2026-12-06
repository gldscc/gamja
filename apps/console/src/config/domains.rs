//! Cohesive domain sub-configurations for [`super::ConsoleConfig`].

use super::types::{
    default_history_samples, default_interval_secs, default_max_pending_upload_bytes,
    default_max_upload_bytes, default_max_upload_sessions, default_nfs_host, default_nfs_port,
    default_upload_ttl_secs, default_upload_work_dir,
};
use model::{Error, Result};
use std::path::PathBuf;

/// Advertised protocol gateway endpoints and optional Autopilot proxy coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleEndpointsConfig {
    pub s3_endpoint: Option<String>,
    pub table_endpoint: Option<String>,
    pub webdav_endpoint: Option<String>,
    pub nfs_public_host: String,
    pub nfs_public_port: u16,
    pub registry_endpoint: Option<String>,
    pub autopilot_url: Option<String>,
    pub autopilot_operator_token: Option<String>,
    pub autopilot_ingest_token: Option<String>,
}

impl Default for ConsoleEndpointsConfig {
    fn default() -> Self {
        Self {
            s3_endpoint: None,
            table_endpoint: None,
            webdav_endpoint: None,
            nfs_public_host: default_nfs_host(),
            nfs_public_port: default_nfs_port(),
            registry_endpoint: None,
            autopilot_url: None,
            autopilot_operator_token: None,
            autopilot_ingest_token: None,
        }
    }
}

impl ConsoleEndpointsConfig {
    pub fn validate(&self) -> Result<()> {
        validate_autopilot_settings(
            self.autopilot_url.as_deref(),
            self.autopilot_operator_token.as_deref(),
            self.autopilot_ingest_token.as_deref(),
        )
    }
}

/// Resumable console upload spool path, byte caps, concurrency, and TTL bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleUploadLimits {
    pub upload_work_directory: PathBuf,
    pub max_upload_bytes: u64,
    pub max_pending_upload_bytes: u64,
    pub max_upload_sessions: usize,
    pub upload_ttl_seconds: u64,
}

impl Default for ConsoleUploadLimits {
    fn default() -> Self {
        Self {
            upload_work_directory: default_upload_work_dir(),
            max_upload_bytes: default_max_upload_bytes(),
            max_pending_upload_bytes: default_max_pending_upload_bytes(),
            max_upload_sessions: default_max_upload_sessions(),
            upload_ttl_seconds: default_upload_ttl_secs(),
        }
    }
}

impl ConsoleUploadLimits {
    pub fn validate(&self) -> Result<()> {
        validate_upload_limits(
            self.max_upload_bytes,
            self.max_pending_upload_bytes,
            self.max_upload_sessions,
            self.upload_ttl_seconds,
        )
    }
}

/// Telemetry polling cadence, ring history depth, and direct-admin toggle for `gamja-console`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleTelemetryConfig {
    pub interval_seconds: u64,
    pub history_samples: usize,
    pub allow_direct_admin: bool,
}

impl Default for ConsoleTelemetryConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_interval_secs(),
            history_samples: default_history_samples(),
            allow_direct_admin: false,
        }
    }
}

impl ConsoleTelemetryConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1..=60).contains(&self.interval_seconds) || !(1..=120).contains(&self.history_samples)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-console resource or sampling bounds".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_upload_limits(
    max_upload_bytes: u64,
    max_pending_upload_bytes: u64,
    max_upload_sessions: usize,
    upload_ttl_seconds: u64,
) -> Result<()> {
    if max_upload_bytes == 0
        || max_pending_upload_bytes < max_upload_bytes
        || !(1..=8192).contains(&max_upload_sessions)
        || !(60..=30 * 86_400).contains(&upload_ttl_seconds)
    {
        return Err(Error::InvalidArgument(
            "invalid gamja-console resource or sampling bounds".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_autopilot_settings(
    autopilot_url: Option<&str>,
    autopilot_operator_token: Option<&str>,
    autopilot_ingest_token: Option<&str>,
) -> Result<()> {
    if let Some(url) = autopilot_url {
        crate::autopilot_proxy::validate_autopilot_url(url)?;
    }
    for (name, token) in [
        ("autopilot_operator_token", autopilot_operator_token),
        ("autopilot_ingest_token", autopilot_ingest_token),
    ] {
        if let Some(tok) = token
            && tok.trim().is_empty()
        {
            return Err(Error::InvalidArgument(
                format!("{name} must not be empty when set").into(),
            ));
        }
    }
    Ok(())
}
