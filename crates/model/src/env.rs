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

// Shared daemon runtime, metrics & reverse-proxy origin security
pub const METRICS_BIND: &str = "GAMJA_METRICS_BIND";
pub const DRAIN_TIMEOUT_SECS: &str = "GAMJA_DRAIN_TIMEOUT_SECS";
pub const AGENT_WAIT_SECS: &str = "GAMJA_AGENT_WAIT_SECS";
pub const AUTHZ_BOOTSTRAP_FILE: &str = "GAMJA_AUTHZ_BOOTSTRAP_FILE";
pub const SECURITY_MAX_STALENESS_SECS: &str = "GAMJA_SECURITY_MAX_STALENESS_SECS";
pub const IO_WORKER_THREADS: &str = "GAMJA_IO_WORKER_THREADS";
pub const FANOUT_WORKERS: &str = "GAMJA_FANOUT_WORKERS";
pub const PUBLIC_ORIGIN: &str = "GAMJA_PUBLIC_ORIGIN";
pub const ALLOW_INSECURE_LOOPBACK: &str = "GAMJA_ALLOW_INSECURE_LOOPBACK";
pub const TRUSTED_PROXY_IPS: &str = "GAMJA_TRUSTED_PROXY_IPS";
pub const TRUSTED_PROXY_CIDRS: &str = "GAMJA_TRUSTED_PROXY_CIDRS";

// Service bind & cross-service endpoints / credentials
pub const AGENT_BIND: &str = "GAMJA_AGENT_BIND";
pub const DEVICES: &str = "GAMJA_DEVICES";
pub const METADATA_DIR: &str = "GAMJA_METADATA_DIR";
pub const NFS_DATASET: &str = "GAMJA_NFS_DATASET";
pub const AUTOPILOT_BIND: &str = "GAMJA_AUTOPILOT_BIND";
pub const AUTOPILOT_URL: &str = "GAMJA_AUTOPILOT_URL";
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
pub const SQS_BIND: &str = "GAMJA_SQS_BIND";
pub const LAMBDA_BIND: &str = "GAMJA_LAMBDA_BIND";
pub const LAMBDA_REGION: &str = "GAMJA_LAMBDA_REGION";
pub const LAMBDA_MAX_CONNECTIONS: &str = "GAMJA_LAMBDA_MAX_CONNECTIONS";
pub const LAMBDA_S3_ENDPOINT: &str = "GAMJA_LAMBDA_S3_ENDPOINT";
pub const LAMBDA_SQS_ENDPOINT: &str = "GAMJA_LAMBDA_SQS_ENDPOINT";
pub const LAMBDA_TABLE_ENDPOINT: &str = "GAMJA_LAMBDA_TABLE_ENDPOINT";
pub const RDB_ADDR: &str = "GAMJA_RDB_ADDR";
pub const RDB_BIND: &str = "GAMJA_RDB_BIND";
pub const RDB_DATA_API_ADDR: &str = "GAMJA_RDB_DATA_API_ADDR";
pub const RDB_DATA_API_BIND: &str = "GAMJA_RDB_DATA_API_BIND";
pub const RDB_REGION: &str = "GAMJA_RDB_REGION";
pub const RDB_CLUSTER: &str = "GAMJA_RDB_CLUSTER";
pub const ID_VAULT_BIND: &str = "GAMJA_ID_VAULT_BIND";
pub const ID_VAULT_URL: &str = "GAMJA_ID_VAULT_URL";
pub const KMS_ENDPOINT: &str = "GAMJA_KMS_ENDPOINT";
pub const K8S_ENROLL_TOKEN_FILE: &str = "GAMJA_K8S_ENROLL_TOKEN_FILE";
pub const VAULT_ADDR: &str = "GAMJA_VAULT_ADDR";
pub const VAULT_TOKEN: &str = "GAMJA_VAULT_TOKEN";

// Structured daemon logging
pub const LOG_FORMAT: &str = "GAMJA_LOG_FORMAT";
pub const LOG_LEVEL: &str = "GAMJA_LOG_LEVEL";

/// Parse a canonical boolean flag or environment value (`1|true|yes|on` / `0|false|no|off`,
/// trimmed and ASCII case-insensitive).
pub fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_accepts_canonical_tokens_and_rejects_invalid() {
        for truthy in ["1", "true", "TRUE", " yes ", "On", "  ON\t"] {
            assert_eq!(parse_bool(truthy), Some(true), "{truthy:?}");
        }
        for falsy in ["0", "false", "FALSE", " no ", "Off", "  OFF\n"] {
            assert_eq!(parse_bool(falsy), Some(false), "{falsy:?}");
        }
        for bad in ["", "   ", "maybe", "2", "t", "f", "enabled"] {
            assert_eq!(parse_bool(bad), None, "{bad:?}");
        }
    }
}
