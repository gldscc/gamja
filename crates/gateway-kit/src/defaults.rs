//! Shared daemon configuration defaults, port checks,
//! and declarative environment-override helpers (`EnvReader`).

use model::{Error, Result, env, text::csv_entries};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};
use transport::{BootstrapConfig, BootstrapSettings};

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

/// Default authorization security-sync staleness threshold in seconds (`120`).
pub use model::DEFAULT_SECURITY_MAX_STALENESS_SECS;

/// Default authorization security-sync staleness threshold in seconds (`120`).
pub const fn default_security_max_staleness_secs() -> u64 {
    DEFAULT_SECURITY_MAX_STALENESS_SECS
}

/// Default maximum concurrent connections (`64`).
pub const fn default_connections() -> usize {
    64
}

/// Default worker / blocking-thread pool size (`4`).
pub const fn default_workers() -> usize {
    4
}

pub use contracts::serde_defaults::{default_public_origin, default_true};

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

/// Resolve `path` relative to `base` when `path` is not already absolute.
pub fn resolve_relative_path(base: &Path, path: &mut PathBuf) {
    if !path.is_absolute() {
        *path = base.join(&*path);
    }
}

/// Reject configurations where `bind` and `metrics_bind` collide on the same IP/port.
pub fn check_distinct_port(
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
        return Err(Error::InvalidArgument(err_msg.into()));
    }
    Ok(())
}

/// Parse standard boolean env values (`1|true|yes|on` / `0|false|no|off`, case-insensitive).
pub fn parse_bool_env(raw: &str) -> Result<bool> {
    env::parse_bool(raw).ok_or_else(|| Error::InvalidArgument("invalid boolean env value".into()))
}

pub use model::text::split_csv as split_csv_entries;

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

    /// Parse `key` via [`FromStr`], mapping parse failure to `Error::invalid_input(err_msg, e)`.
    pub fn parse<T>(&self, key: &str, err_msg: &'static str) -> Result<Option<T>>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        self.get(key)
            .map(|v| v.parse::<T>().map_err(|e| Error::invalid_input(err_msg, e)))
            .transpose()
    }

    /// Parse and assign `*target` when `key` is non-empty.
    pub fn set_parsed<T>(&self, key: &str, target: &mut T, err_msg: &'static str) -> Result<()>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        if let Some(val) = self.parse(key, err_msg)? {
            *target = val;
        }
        Ok(())
    }

    /// Parse and assign `*target = Some(val)` when `key` is non-empty.
    pub fn set_opt_parsed<T>(
        &self,
        key: &str,
        target: &mut Option<T>,
        err_msg: &'static str,
    ) -> Result<()>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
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
            *target = csv_entries(&v)
                .map(&mut parse_item)
                .collect::<Result<Vec<_>>>()?;
        }
        Ok(())
    }

    /// Parse `GAMJA_METRICS_BIND` supporting `"off" | "none" | "disabled"` -> `None`.
    pub fn set_metrics_bind(&self, target: &mut Option<SocketAddr>) -> Result<()> {
        if let Some(v) = self.get(env::METRICS_BIND) {
            *target = if matches!(v.as_str(), "off" | "none" | "disabled") {
                None
            } else {
                Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND".into()))?,
                )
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
            for entry in csv_entries(&v) {
                let (name, ds) = entry
                    .split_once('=')
                    .ok_or(Error::InvalidArgument(format_err.into()))?;
                let id = ds
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument(id_err.into()))?;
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
        self.set_csv_mapped(env::TRUSTED_PROXY_IPS, trusted_proxy_ips, |s| {
            s.parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_TRUSTED_PROXY_IPS".into()))
        })?;
        self.set_csv(env::TRUSTED_PROXY_CIDRS, trusted_proxy_cidrs);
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
        self.set_bool(env::ALLOW_INSECURE_LOOPBACK, allow_insecure_loopback)?;
        self.apply_trusted_proxy_env(trusted_proxy_ips, trusted_proxy_cidrs)
    }

    /// Apply `origin_keys` and `GAMJA_ALLOW_INSECURE_LOOPBACK` for an edge-fronted cluster mTLS
    /// gateway. Such gateways trust forwarded headers only from verified `PeerRole::Edge` peers,
    /// so any configured trusted proxy IP/CIDR (file or `GAMJA_TRUSTED_PROXY_*`) fails closed.
    pub fn apply_edge_origin_env(
        &self,
        origin_keys: &[&str],
        public_origin: &mut String,
        allow_insecure_loopback: &mut bool,
        trusted_proxy_ips: &[IpAddr],
        trusted_proxy_cidrs: &[String],
    ) -> Result<()> {
        self.set_str_any(origin_keys, public_origin);
        self.set_bool(env::ALLOW_INSECURE_LOOPBACK, allow_insecure_loopback)?;
        let env_set = self.get(env::TRUSTED_PROXY_IPS).is_some()
            || self.get(env::TRUSTED_PROXY_CIDRS).is_some();
        if env_set || !trusted_proxy_ips.is_empty() || !trusted_proxy_cidrs.is_empty() {
            return Err(Error::InvalidArgument(
                "trusted proxy IPs/CIDRs are not supported on edge-fronted gateways; \
                 forwarded headers are trusted only from PeerRole::Edge mTLS peers"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Apply `GAMJA_DRAIN_TIMEOUT_SECS` and `GAMJA_AGENT_WAIT_SECS` overrides.
    pub fn apply_drain_and_agent_wait(
        &self,
        drain_timeout_seconds: &mut u64,
        agent_wait_seconds: &mut u64,
    ) -> Result<()> {
        self.set_parsed(
            env::DRAIN_TIMEOUT_SECS,
            drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        self.set_parsed(
            env::AGENT_WAIT_SECS,
            agent_wait_seconds,
            "invalid GAMJA_AGENT_WAIT_SECS",
        )
    }

    /// Apply `GAMJA_CONTROLLER` / `GAMJA_AGENT` bootstrap override into `bootstrap` when present,
    /// then `GAMJA_CERT_DNS` / `GAMJA_CERT_IPS` leaf SAN overrides onto file-based settings.
    pub fn apply_bootstrap_settings(
        &self,
        bootstrap: &mut Option<BootstrapSettings>,
    ) -> Result<()> {
        if self.has_any(&[env::CONTROLLER, env::AGENT]) {
            let boot = BootstrapConfig::from_env_with(&self.get)?;
            *bootstrap = Some(BootstrapSettings::from(boot));
        }
        if let Some(boot) = bootstrap.as_mut() {
            if let Some(raw) = (self.get)(env::CERT_DNS) {
                boot.cert_dns = model::text::split_csv(&raw);
            }
            if let Some(raw) = (self.get)(env::CERT_IPS) {
                boot.cert_ips = model::text::split_csv(&raw);
            }
        }
        Ok(())
    }

    /// Apply `GAMJA_SECURITY_MAX_STALENESS_SECS` override into `max_staleness_secs`.
    pub fn apply_security_staleness(&self, max_staleness_secs: &mut u64) -> Result<()> {
        self.set_parsed(
            env::SECURITY_MAX_STALENESS_SECS,
            max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )
    }

    /// Apply `GAMJA_AUTHZ_BOOTSTRAP_FILE` and `GAMJA_SECURITY_MAX_STALENESS_SECS` overrides.
    pub fn apply_authz_env(
        &self,
        bootstrap_file: &mut Option<PathBuf>,
        max_staleness_secs: &mut u64,
    ) -> Result<()> {
        self.set_opt_path(env::AUTHZ_BOOTSTRAP_FILE, bootstrap_file);
        self.apply_security_staleness(max_staleness_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_csv_preserves_defaults_for_missing_or_blank_values() {
        let env = EnvReader::new(|key| (key == "BLANK").then(|| " \t ".to_owned()));
        let mut entries = vec!["default".to_owned()];

        env.set_csv("MISSING", &mut entries);
        assert_eq!(entries, ["default"]);
        env.set_csv("BLANK", &mut entries);
        assert_eq!(entries, ["default"]);
    }

    #[test]
    fn set_csv_replaces_defaults_with_trimmed_nonempty_entries() {
        let env = EnvReader::new(|key| match key {
            "EMPTY_ENTRIES" => Some(" , , ".to_owned()),
            "ENTRIES" => Some(" alpha, ,beta, alpha, ".to_owned()),
            _ => None,
        });
        let mut entries = vec!["default".to_owned()];

        env.set_csv("EMPTY_ENTRIES", &mut entries);
        assert!(entries.is_empty());
        env.set_csv("ENTRIES", &mut entries);
        assert_eq!(entries, ["alpha", "beta", "alpha"]);
    }

    #[test]
    fn set_csv_mapped_stops_at_first_error_and_preserves_target() {
        let env = EnvReader::new(|_| Some(" a, , b, c ".into()));
        let mut visited = Vec::new();
        let mut entries = vec!["default".to_owned()];

        let result = env.set_csv_mapped("ENTRIES", &mut entries, |item| {
            visited.push(item.to_owned());
            if item == "b" {
                return Err(Error::InvalidArgument("invalid entry".into()));
            }
            Ok(item.to_owned())
        });

        assert!(matches!(result, Err(Error::InvalidArgument(msg)) if msg == "invalid entry"));
        assert_eq!(visited, ["a", "b"]);
        assert_eq!(entries, ["default"]);
    }

    #[test]
    fn trusted_proxy_ips_preserve_override_and_error_behavior() -> Result<()> {
        let default_ips: Vec<IpAddr> = vec![Ipv4Addr::LOCALHOST.into()];
        let default_cidrs = vec!["192.0.2.0/24".to_owned()];
        for (raw, expected) in [
            (None, default_ips.as_slice()),
            (Some(" \t "), default_ips.as_slice()),
            (Some(" , , "), &[][..]),
            (
                Some(" 192.0.2.1, , 2001:db8::1,\u{2003}192.0.2.1, "),
                &[
                    "192.0.2.1".parse().unwrap(),
                    "2001:db8::1".parse().unwrap(),
                    "192.0.2.1".parse().unwrap(),
                ],
            ),
        ] {
            let env = EnvReader::new(|key| match key {
                env::TRUSTED_PROXY_IPS => raw.map(str::to_owned),
                _ => None,
            });
            let mut ips = default_ips.clone();
            let mut cidrs = default_cidrs.clone();
            env.apply_trusted_proxy_env(&mut ips, &mut cidrs)?;
            assert_eq!(ips, expected, "input {raw:?}");
            assert_eq!(cidrs, default_cidrs);
        }

        let env = EnvReader::new(|key| match key {
            env::TRUSTED_PROXY_IPS => Some("192.0.2.1, invalid-ip, 2001:db8::1".into()),
            env::TRUSTED_PROXY_CIDRS => Some("198.51.100.0/24".into()),
            _ => None,
        });
        let mut ips = default_ips.clone();
        let mut cidrs = default_cidrs.clone();
        assert!(matches!(
            env.apply_trusted_proxy_env(&mut ips, &mut cidrs),
            Err(Error::InvalidArgument(msg)) if msg == "invalid GAMJA_TRUSTED_PROXY_IPS"
        ));
        assert_eq!(ips, default_ips);
        assert_eq!(cidrs, default_cidrs);
        Ok(())
    }

    #[test]
    fn insert_u64_map_keeps_prior_inserts_and_reports_the_first_error() -> Result<()> {
        let env = EnvReader::new(|key| match key {
            "BLANK" => Some(" \t ".into()),
            "EMPTY_ENTRIES" => Some(" , , ".into()),
            "BAD_FORMAT" => Some(" beta = 2, , alpha = 3, beta = 4, missing, later=5 ".into()),
            "BAD_ID" => Some("alpha=6, invalid=7=8, missing".into()),
            _ => None,
        });
        let mut map = BTreeMap::from([("alpha".to_owned(), 1), ("default".to_owned(), 0)]);
        for key in ["MISSING", "BLANK", "EMPTY_ENTRIES"] {
            env.insert_u64_map(key, &mut map, "missing equals", "invalid id")?;
        }
        assert_eq!(
            map,
            BTreeMap::from([("alpha".into(), 1), ("default".into(), 0)])
        );

        assert!(matches!(
            env.insert_u64_map("BAD_FORMAT", &mut map, "missing equals", "invalid id"),
            Err(Error::InvalidArgument(msg)) if msg == "missing equals"
        ));
        assert_eq!(
            map,
            BTreeMap::from([
                ("alpha".into(), 3),
                ("beta".into(), 4),
                ("default".into(), 0)
            ])
        );

        assert!(matches!(
            env.insert_u64_map("BAD_ID", &mut map, "missing equals", "invalid id"),
            Err(Error::InvalidArgument(msg)) if msg == "invalid id"
        ));
        assert_eq!(
            map,
            BTreeMap::from([
                ("alpha".into(), 6),
                ("beta".into(), 4),
                ("default".into(), 0)
            ])
        );
        Ok(())
    }

    #[test]
    fn defaults_env_reader_and_port_validation() -> Result<()> {
        assert_eq!(
            default_metrics_bind(),
            Some(loopback_addr(DEFAULT_METRICS_PORT))
        );
        assert_eq!(
            (
                default_drain_secs(),
                default_agent_wait_secs(),
                default_timeout_secs(),
                default_connections(),
                default_workers()
            ),
            (30, 30, 30, 64, 4)
        );
        assert!(
            default_true()
                && default_public_origin() == "https://gamja.local"
                && default_nfs_host() == "localhost"
                && default_nfs_port() == 2049
        );
        assert_eq!(
            (
                default_stream_bytes(),
                default_stream_count(),
                default_spool_bytes()
            ),
            (64 * 1024, 2, 16 << 30)
        );

        let env = EnvReader::new(|k| match k {
            "A_STR" => Some("  hello  ".into()),
            "A_EMPTY" => Some("   ".into()),
            "A_NUM" => Some(" 42 ".into()),
            "A_BOOL" => Some("Yes".into()),
            env::METRICS_BIND => Some("disabled".into()),
            env::TRUSTED_PROXY_IPS => Some("127.0.0.1, ::1".into()),
            env::TRUSTED_PROXY_CIDRS => Some("10.0.0.0/8, , 192.168.0.0/16".into()),
            "MAP" => Some("b1 = 10, b2=20".into()),
            "BAD_NUM" => Some("abc".into()),
            "BAD_BOOL" => Some("maybe".into()),
            _ => None,
        });
        assert_eq!(
            (env.get("A_STR").as_deref(), env.get("A_EMPTY")),
            (Some("hello"), None)
        );
        let (mut num, mut flag, mut metrics, mut ips, mut cidrs, mut map) = (
            0usize,
            false,
            default_metrics_bind(),
            vec![],
            vec![],
            BTreeMap::new(),
        );
        env.set_parsed("A_NUM", &mut num, "bad")?;
        env.set_bool("A_BOOL", &mut flag)?;
        env.set_metrics_bind(&mut metrics)?;
        env.apply_trusted_proxy_env(&mut ips, &mut cidrs)?;
        env.insert_u64_map("MAP", &mut map, "fmt", "id")?;
        assert_eq!(
            (
                num,
                flag,
                metrics,
                ips.len(),
                cidrs,
                map.get("b1"),
                map.get("b2")
            ),
            (
                42,
                true,
                None,
                2,
                vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
                Some(&10),
                Some(&20)
            )
        );
        assert!(matches!(
            env.parse::<u64>("BAD_NUM", "bad"),
            Err(Error::InvalidArgument(ref msg)) if msg.starts_with("bad:")
        ));
        assert!(matches!(
            env.get_bool("BAD_BOOL"),
            Err(Error::InvalidArgument(_))
        ));

        check_distinct_port(loopback_addr(9000), default_metrics_bind(), "clash")?;
        assert!(matches!(
            check_distinct_port(
                loopback_addr(DEFAULT_METRICS_PORT),
                default_metrics_bind(),
                "clash"
            ),
            Err(Error::InvalidArgument(std::borrow::Cow::Borrowed("clash")))
        ));
        Ok(())
    }
}
