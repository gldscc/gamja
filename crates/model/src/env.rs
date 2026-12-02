#![forbid(unsafe_code)]
//! Canonical cross-service `GAMJA_*` environment variable keys.

// Cluster & direct transport bootstrap
pub const CONTROLLER: &str = "GAMJA_CONTROLLER";
pub const AGENT: &str = "GAMJA_AGENT";
pub const JOIN_TOKEN: &str = "GAMJA_JOIN_TOKEN";
pub const PKI_DIR: &str = "GAMJA_PKI_DIR";
pub const TLS_DIR: &str = "GAMJA_TLS_DIR";
pub const NODE_ID: &str = "GAMJA_NODE_ID";
pub const CERT_DNS: &str = "GAMJA_CERT_DNS";
pub const CERT_IPS: &str = "GAMJA_CERT_IPS";
pub const RENEW_BEFORE_SECS: &str = "GAMJA_RENEW_BEFORE_SECS";
pub const DISCOVER_WAIT_MS: &str = "GAMJA_DISCOVER_WAIT_MS";
pub const AGENT_TOKEN: &str = "GAMJA_AGENT_TOKEN";
pub const AGENT_TOKEN_FILE: &str = "GAMJA_AGENT_TOKEN_FILE";

// Shared daemon runtime, metrics & reverse-proxy origin security
pub const METRICS_BIND: &str = "GAMJA_METRICS_BIND";
pub const DRAIN_TIMEOUT_SECS: &str = "GAMJA_DRAIN_TIMEOUT_SECS";
pub const AGENT_WAIT_SECS: &str = "GAMJA_AGENT_WAIT_SECS";
pub const IO_WORKER_THREADS: &str = "GAMJA_IO_WORKER_THREADS";
pub const PUBLIC_ORIGIN: &str = "GAMJA_PUBLIC_ORIGIN";
pub const ALLOW_INSECURE_LOOPBACK: &str = "GAMJA_ALLOW_INSECURE_LOOPBACK";
pub const TRUSTED_PROXY_IPS: &str = "GAMJA_TRUSTED_PROXY_IPS";
pub const TRUSTED_PROXY_CIDRS: &str = "GAMJA_TRUSTED_PROXY_CIDRS";

// Service bind & cross-service endpoints / credentials
pub const AGENT_BIND: &str = "GAMJA_AGENT_BIND";
pub const DEVICES: &str = "GAMJA_DEVICES";
pub const NFS_DATASET: &str = "GAMJA_NFS_DATASET";
pub const AUTOPILOT_BIND: &str = "GAMJA_AUTOPILOT_BIND";
pub const AUTOPILOT_URL: &str = "GAMJA_AUTOPILOT_URL";
pub const AUTOPILOT_API_TOKEN: &str = "GAMJA_AUTOPILOT_API_TOKEN";
pub const CONSOLE: &str = "GAMJA_CONSOLE";
pub const CONSOLE_BIND: &str = "GAMJA_CONSOLE_BIND";
pub const CONSOLE_USER: &str = "GAMJA_CONSOLE_USER";
pub const CONSOLE_PASSWORD: &str = "GAMJA_CONSOLE_PASSWORD";
pub const CONSOLE_COOKIE: &str = "GAMJA_CONSOLE_COOKIE";
pub const CONSOLE_CSRF: &str = "GAMJA_CONSOLE_CSRF";
pub const S3_BIND: &str = "GAMJA_S3_BIND";
pub const NFS_BIND: &str = "GAMJA_NFS_BIND";
pub const REGISTRY_BIND: &str = "GAMJA_REGISTRY_BIND";
pub const REGISTRY_PUBLIC_ORIGIN: &str = "GAMJA_REGISTRY_PUBLIC_ORIGIN";
pub const WEBDAV_BIND: &str = "GAMJA_WEBDAV_BIND";
pub const TABLE_BIND: &str = "GAMJA_TABLE_BIND";

// Structured daemon logging
pub const LOG_FORMAT: &str = "GAMJA_LOG_FORMAT";
pub const LOG_LEVEL: &str = "GAMJA_LOG_LEVEL";
