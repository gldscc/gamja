//! Shared daemon configuration defaults, bounded file readers, port checks,
//! and declarative environment-override helpers (`EnvReader`).

use crate::{BootstrapConfig, BootstrapSettings};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

/// Default maximum config file size (128 KiB) shared by stateless gateways and console/autopilot.
pub const DEFAULT_CONFIG_BYTES: usize = 128 * 1024;

/// Default Prometheus metrics / health-probe port (`127.0.0.1:9090`).
pub const DEFAULT_METRICS_PORT: u16 = 9090;

/// Construct an IPv4 loopback [`SocketAddr`] on `port`.
pub const fn loopback_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Default `:9090` loopback metrics/probe bind address shared across all Gamja daemons.
pub const fn default_metrics_bind() -> Option<SocketAddr> {
    Some(loopback_addr(DEFAULT_METRICS_PORT))
}

/// Default graceful drain timeout in seconds (`30`).
pub const fn default_drain_secs() -> u64 {
    30
}

/// Default initial agent readiness wait timeout in seconds (`30`).
pub const fn default_agent_wait_secs() -> u64 {
    30
}

/// Default per-request timeout in seconds (`30`).
pub const fn default_timeout_secs() -> u64 {
    30
}

/// Default maximum concurrent connections (`64`).
pub const fn default_connections() -> usize {
    64
}

/// Default worker / blocking-thread pool size (`4`).
pub const fn default_workers() -> usize {
    4
}

/// Serde default helper returning `true`.
pub const fn default_true() -> bool {
    true
}

/// Default HTTP public origin (`https://gamja.local`).
pub fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}

/// Default advertised NFS share host (`localhost`).
pub fn default_nfs_host() -> String {
    "localhost".to_owned()
}

/// Default advertised NFS port (`2049`).
pub const fn default_nfs_port() -> u16 {
    2049
}

/// Default streaming body chunk buffer size in bytes (`64 KiB`).
pub const fn default_stream_bytes() -> usize {
    64 * 1024
}

/// Default streaming body buffer count (`2`).
pub const fn default_stream_count() -> usize {
    2
}

/// Default upload/staging spool ceiling in bytes (`16 GiB`).
pub const fn default_spool_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}

/// Read a UTF-8 configuration file bounded to `max_bytes`, preserving caller-specific error messages.
pub fn read_bounded_utf8_config(
    path: &Path,
    max_bytes: usize,
    too_large_msg: &'static str,
    utf8_msg: &'static str,
) -> Result<String> {
    let mut raw = Vec::new();
    File::open(path)?
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(Error::InvalidArgument(too_large_msg));
    }
    String::from_utf8(raw).map_err(|_| Error::InvalidArgument(utf8_msg))
}

/// Resolve `path` relative to `base` when `path` is not already absolute.
pub fn resolve_relative_path(base: &Path, path: &mut PathBuf) {
    if !path.is_absolute() {
        *path = base.join(&*path);
    }
}

/// Reject configurations where `bind` and `metrics_bind` collide on the same IP/port.
pub fn validate_distinct_metrics_port(
    bind: SocketAddr,
    metrics_bind: Option<SocketAddr>,
    err_msg: &'static str,
) -> Result<()> {
    if let Some(metrics) = metrics_bind
        && metrics.port() != 0
        && bind.port() != 0
        && metrics.port() == bind.port()
        && (metrics.ip() == bind.ip()
            || metrics.ip().is_unspecified()
            || bind.ip().is_unspecified())
    {
        return Err(Error::InvalidArgument(err_msg));
    }
    Ok(())
}

/// Parse standard boolean env values (`1|true|yes|on` / `0|false|no|off`, case-insensitive).
pub fn parse_bool_env(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
    }
}

/// Split a comma-separated string into trimmed, non-empty owned entries.
pub fn split_csv_entries(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Declarative environment-variable reader for daemon configuration structs.
pub struct EnvReader<F> {
    get: F,
}

impl<F> EnvReader<F>
where
    F: Fn(&str) -> Option<String>,
{
    /// Wrap an environment lookup closure (`|k| std::env::var(k).ok()` or test mock).
    pub fn new(get: F) -> Self {
        Self { get }
    }

    /// Access the underlying lookup closure (e.g. for `BootstrapConfig::from_env_with`).
    pub fn getter(&self) -> &F {
        &self.get
    }

    /// Read a trimmed non-empty value for `key`.
    pub fn get(&self, key: &str) -> Option<String> {
        (self.get)(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    /// Read the first trimmed non-empty value among `keys`.
    pub fn get_any(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|key| self.get(key))
    }

    /// Return `true` if `key` has a trimmed non-empty value.
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Return `true` if any key in `keys` has a trimmed non-empty value.
    pub fn has_any(&self, keys: &[&str]) -> bool {
        keys.iter().any(|key| self.has(key))
    }

    /// Overwrite `*target` when `key` is non-empty.
    pub fn set_str(&self, key: &str, target: &mut String) {
        if let Some(v) = self.get(key) {
            *target = v;
        }
    }

    /// Overwrite `*target` with the first non-empty key in `keys`.
    pub fn set_str_any(&self, keys: &[&str], target: &mut String) {
        if let Some(v) = self.get_any(keys) {
            *target = v;
        }
    }

    /// Overwrite `*target = Some(v)` when `key` is non-empty.
    pub fn set_opt_str(&self, key: &str, target: &mut Option<String>) {
        if let Some(v) = self.get(key) {
            *target = Some(v);
        }
    }

    /// Overwrite `*target` as a [`PathBuf`] when `key` is non-empty.
    pub fn set_path(&self, key: &str, target: &mut PathBuf) {
        if let Some(v) = self.get(key) {
            *target = PathBuf::from(v);
        }
    }

    /// Overwrite `*target = Some(PathBuf::from(v))` when `key` is non-empty.
    pub fn set_opt_path(&self, key: &str, target: &mut Option<PathBuf>) {
        if let Some(v) = self.get(key) {
            *target = Some(PathBuf::from(v));
        }
    }

    /// Parse `key` via [`FromStr`], mapping parse failure to `Error::InvalidArgument(err_msg)`.
    pub fn parse<T: FromStr>(&self, key: &str, err_msg: &'static str) -> Result<Option<T>> {
        self.get(key)
            .map(|v| v.parse::<T>().map_err(|_| Error::InvalidArgument(err_msg)))
            .transpose()
    }

    /// Parse and assign `*target` when `key` is non-empty.
    pub fn set_parsed<T: FromStr>(
        &self,
        key: &str,
        target: &mut T,
        err_msg: &'static str,
    ) -> Result<()> {
        if let Some(val) = self.parse(key, err_msg)? {
            *target = val;
        }
        Ok(())
    }

    /// Parse and assign `*target = Some(val)` when `key` is non-empty.
    pub fn set_opt_parsed<T: FromStr>(
        &self,
        key: &str,
        target: &mut Option<T>,
        err_msg: &'static str,
    ) -> Result<()> {
        if let Some(val) = self.parse(key, err_msg)? {
            *target = Some(val);
        }
        Ok(())
    }

    /// Parse and assign a boolean env override when `key` is non-empty.
    pub fn set_bool(&self, key: &str, target: &mut bool) -> Result<()> {
        if let Some(v) = self.get(key) {
            *target = parse_bool_env(&v)?;
        }
        Ok(())
    }

    /// Parse an optional boolean env override.
    pub fn get_bool(&self, key: &str) -> Result<Option<bool>> {
        self.get(key).as_deref().map(parse_bool_env).transpose()
    }

    /// Parse comma-separated trimmed entries into `*target` when `key` is non-empty.
    pub fn set_csv(&self, key: &str, target: &mut Vec<String>) {
        if let Some(v) = self.get(key) {
            *target = split_csv_entries(&v);
        }
    }

    /// Parse comma-separated trimmed items using `parse_item` when `key` is non-empty.
    pub fn set_csv_mapped<T>(
        &self,
        key: &str,
        target: &mut Vec<T>,
        mut parse_item: impl FnMut(&str) -> Result<T>,
    ) -> Result<()> {
        if let Some(v) = self.get(key) {
            *target = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(&mut parse_item)
                .collect::<Result<Vec<_>>>()?;
        }
        Ok(())
    }

    /// Parse `GAMJA_METRICS_BIND` supporting `"off" | "none" | "disabled"` -> `None`.
    pub fn set_metrics_bind(&self, target: &mut Option<SocketAddr>) -> Result<()> {
        self.set_metrics_bind_keys(
            &["GAMJA_METRICS_BIND"],
            target,
            "invalid GAMJA_METRICS_BIND",
        )
    }

    /// Parse the first present metrics-bind key supporting `"off" | "none" | "disabled"` -> `None`.
    pub fn set_metrics_bind_keys(
        &self,
        keys: &[&str],
        target: &mut Option<SocketAddr>,
        err_msg: &'static str,
    ) -> Result<()> {
        if let Some(v) = self.get_any(keys) {
            *target = if matches!(v.as_str(), "off" | "none" | "disabled") {
                None
            } else {
                Some(v.parse().map_err(|_| Error::InvalidArgument(err_msg))?)
            };
        }
        Ok(())
    }

    /// Parse comma-separated `<name>=<u64>` pairs into `target` when `key` is non-empty.
    pub fn insert_u64_map(
        &self,
        key: &str,
        target: &mut BTreeMap<String, u64>,
        format_err: &'static str,
        id_err: &'static str,
    ) -> Result<()> {
        if let Some(v) = self.get(key) {
            for entry in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (name, ds) = entry
                    .split_once('=')
                    .ok_or(Error::InvalidArgument(format_err))?;
                let id = ds
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument(id_err))?;
                target.insert(name.trim().to_owned(), id);
            }
        }
        Ok(())
    }

    /// Apply `GAMJA_TRUSTED_PROXY_IPS` and `GAMJA_TRUSTED_PROXY_CIDRS` overrides.
    pub fn apply_trusted_proxy_env(
        &self,
        trusted_proxy_ips: &mut Vec<IpAddr>,
        trusted_proxy_cidrs: &mut Vec<String>,
    ) -> Result<()> {
        self.set_csv_mapped("GAMJA_TRUSTED_PROXY_IPS", trusted_proxy_ips, |s| {
            s.parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_TRUSTED_PROXY_IPS"))
        })?;
        self.set_csv("GAMJA_TRUSTED_PROXY_CIDRS", trusted_proxy_cidrs);
        Ok(())
    }

    /// Apply `origin_keys`, `GAMJA_ALLOW_INSECURE_LOOPBACK`, and trusted proxy env overrides.
    pub fn apply_origin_security_env(
        &self,
        origin_keys: &[&str],
        public_origin: &mut String,
        allow_insecure_loopback: &mut bool,
        trusted_proxy_ips: &mut Vec<IpAddr>,
        trusted_proxy_cidrs: &mut Vec<String>,
    ) -> Result<()> {
        self.set_str_any(origin_keys, public_origin);
        self.set_bool("GAMJA_ALLOW_INSECURE_LOOPBACK", allow_insecure_loopback)?;
        self.apply_trusted_proxy_env(trusted_proxy_ips, trusted_proxy_cidrs)
    }

    /// Apply `GAMJA_DRAIN_TIMEOUT_SECS` and `GAMJA_AGENT_WAIT_SECS` overrides.
    pub fn apply_drain_and_agent_wait(
        &self,
        drain_timeout_seconds: &mut u64,
        agent_wait_seconds: &mut u64,
    ) -> Result<()> {
        self.set_parsed(
            "GAMJA_DRAIN_TIMEOUT_SECS",
            drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        self.set_parsed(
            "GAMJA_AGENT_WAIT_SECS",
            agent_wait_seconds,
            "invalid GAMJA_AGENT_WAIT_SECS",
        )
    }

    /// Apply `GAMJA_CONTROLLER` / `GAMJA_AGENT` bootstrap override into `bootstrap` when present.
    pub fn apply_bootstrap_settings(
        &self,
        bootstrap: &mut Option<BootstrapSettings>,
    ) -> Result<()> {
        if self.has_any(&["GAMJA_CONTROLLER", "GAMJA_AGENT"]) {
            let boot = BootstrapConfig::from_env_with(&self.get)?;
            *bootstrap = Some(BootstrapSettings::from(boot));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn shared_defaults_match_daemon_contracts() {
        assert_eq!(default_metrics_bind(), Some(loopback_addr(9090)));
        assert_eq!(default_drain_secs(), 30);
        assert_eq!(default_agent_wait_secs(), 30);
        assert_eq!(default_timeout_secs(), 30);
        assert_eq!(default_connections(), 64);
        assert_eq!(default_workers(), 4);
        assert!(default_true());
        assert_eq!(default_public_origin(), "https://gamja.local");
        assert_eq!(default_nfs_host(), "localhost");
        assert_eq!(default_nfs_port(), 2049);
        assert_eq!(default_stream_bytes(), 64 * 1024);
        assert_eq!(default_stream_count(), 2);
        assert_eq!(default_spool_bytes(), 16 * 1024 * 1024 * 1024);
    }

    #[test]
    fn env_reader_parses_scalars_bools_csv_metrics_and_maps() -> Result<()> {
        let env = EnvReader::new(|k| match k {
            "A_STR" => Some("  hello  ".to_owned()),
            "A_EMPTY" => Some("   ".to_owned()),
            "A_NUM" => Some(" 42 ".to_owned()),
            "A_BOOL" => Some("Yes".to_owned()),
            "GAMJA_METRICS_BIND" => Some("disabled".to_owned()),
            "GAMJA_TRUSTED_PROXY_IPS" => Some("127.0.0.1, ::1".to_owned()),
            "GAMJA_TRUSTED_PROXY_CIDRS" => Some("10.0.0.0/8, , 192.168.0.0/16".to_owned()),
            "MAP" => Some("b1 = 10, b2=20".to_owned()),
            _ => None,
        });

        assert_eq!(env.get("A_STR").as_deref(), Some("hello"));
        assert_eq!(env.get("A_EMPTY"), None);

        let mut num = 0usize;
        env.set_parsed("A_NUM", &mut num, "invalid A_NUM")?;
        assert_eq!(num, 42);

        let mut flag = false;
        env.set_bool("A_BOOL", &mut flag)?;
        assert!(flag);

        let mut metrics = default_metrics_bind();
        env.set_metrics_bind(&mut metrics)?;
        assert_eq!(metrics, None);

        let mut ips = Vec::new();
        let mut cidrs = Vec::new();
        env.apply_trusted_proxy_env(&mut ips, &mut cidrs)?;
        assert_eq!(ips.len(), 2);
        assert_eq!(cidrs, vec!["10.0.0.0/8", "192.168.0.0/16"]);

        let mut map = BTreeMap::new();
        env.insert_u64_map("MAP", &mut map, "bad fmt", "bad id")?;
        assert_eq!(map.get("b1"), Some(&10));
        assert_eq!(map.get("b2"), Some(&20));

        let bad_env = EnvReader::new(|k| match k {
            "BAD_NUM" => Some("abc".to_owned()),
            "BAD_BOOL" => Some("maybe".to_owned()),
            _ => None,
        });
        assert!(matches!(
            bad_env.parse::<u64>("BAD_NUM", "invalid BAD_NUM"),
            Err(Error::InvalidArgument("invalid BAD_NUM"))
        ));
        assert!(matches!(
            bad_env.get_bool("BAD_BOOL"),
            Err(Error::InvalidArgument("invalid boolean env value"))
        ));
        Ok(())
    }

    #[test]
    fn bounded_file_reader_and_port_validation_work() -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(tmp, "bind = \"127.0.0.1:9000\"")?;
        let text = read_bounded_utf8_config(tmp.path(), 1024, "too large", "not utf8")?;
        assert!(text.contains("9000"));

        assert!(matches!(
            read_bounded_utf8_config(tmp.path(), 4, "too large", "not utf8"),
            Err(Error::InvalidArgument("too large"))
        ));

        validate_distinct_metrics_port(loopback_addr(9000), default_metrics_bind(), "port clash")?;
        assert!(matches!(
            validate_distinct_metrics_port(
                loopback_addr(9090),
                default_metrics_bind(),
                "port clash"
            ),
            Err(Error::InvalidArgument("port clash"))
        ));
        Ok(())
    }
}
