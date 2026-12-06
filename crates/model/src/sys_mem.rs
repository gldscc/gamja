//! Host and container cgroup v1/v2 memory detection (strictly `#![forbid(unsafe_code)]`).

/// Linux cgroup v1 reports sentinel values near `i64::MAX` when no limit is configured.
#[cfg(any(target_os = "linux", test))]
const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 60;

#[cfg(target_os = "linux")]
const MAX_PROC_SYS_BYTES: usize = 64 * 1024;

/// Detected host and container cgroup memory snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMemory {
    /// Effective total memory in bytes (`min(host_total, cgroup_limit)` when constrained).
    pub total_bytes: u64,
    /// Effective available memory in bytes (`min(host_available, cgroup_headroom)` when constrained).
    pub available_bytes: u64,
    /// Host total physical RAM (`MemTotal` on Linux, `hw.memsize` on macOS).
    pub host_total_bytes: Option<u64>,
    /// Host available memory (`MemAvailable` falling back to `MemTotal` on Linux).
    pub host_available_bytes: Option<u64>,
    /// Effective finite Linux cgroup v2 (`memory.max`) or v1 (`memory.limit_in_bytes`) limit.
    pub cgroup_limit_bytes: Option<u64>,
    /// Current Linux cgroup v2 (`memory.current`) or v1 (`memory.usage_in_bytes`) usage.
    pub cgroup_current_bytes: Option<u64>,
}

impl SystemMemory {
    /// Construct a [`SystemMemory`] snapshot from detected host and cgroup readings,
    /// computing consistent `total_bytes` and `available_bytes`.
    pub fn from_parts(
        host_total_bytes: Option<u64>,
        host_available_bytes: Option<u64>,
        cgroup_limit_bytes: Option<u64>,
        cgroup_current_bytes: Option<u64>,
    ) -> Self {
        let host_avail = host_available_bytes.or(host_total_bytes);
        let total_bytes = match (host_total_bytes.or(host_avail), cgroup_limit_bytes) {
            (Some(host), Some(cg)) => host.min(cg),
            (Some(host), None) => host,
            (None, Some(cg)) => cg,
            (None, None) => 0,
        };
        let cg_avail =
            cgroup_limit_bytes.map(|limit| limit.saturating_sub(cgroup_current_bytes.unwrap_or(0)));
        let raw_available = match (host_avail, cg_avail) {
            (Some(host), Some(cg)) => host.min(cg),
            (Some(host), None) => host,
            (None, Some(cg)) => cg,
            (None, None) => 0,
        };
        Self {
            total_bytes,
            available_bytes: raw_available.min(total_bytes),
            host_total_bytes,
            host_available_bytes: host_avail,
            cgroup_limit_bytes,
            cgroup_current_bytes,
        }
    }
}

/// Probe host physical memory and active Linux cgroup v1/v2 memory limits.
pub fn detect() -> SystemMemory {
    #[cfg(target_os = "linux")]
    {
        detect_linux()
    }
    #[cfg(target_os = "macos")]
    {
        let total = detect_macos_memsize();
        SystemMemory::from_parts(total, total, None, None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        SystemMemory::default()
    }
}

/// Parse Linux cgroup v2 `memory.max` content, ignoring `"max"` and invalid/zero entries.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v2_memory_max(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&bytes| bytes > 0)
}

/// Parse Linux cgroup v1 `memory.limit_in_bytes` content, ignoring unlimited sentinels (`>= 1 << 60`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v1_memory_limit(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<u64>()
        .ok()
        .filter(|&bytes| bytes > 0 && bytes < CGROUP_V1_UNLIMITED_THRESHOLD)
}

/// Parse Linux cgroup `memory.current` / `memory.usage_in_bytes` content.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_usage_bytes(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Parse Linux `/proc/meminfo`, returning `(MemTotal, MemAvailable.or(MemTotal))` in bytes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_meminfo(content: &str) -> (Option<u64>, Option<u64>) {
    let mut available: Option<u64> = None;
    let mut total: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = parse_meminfo_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_meminfo_bytes(rest);
        }
    }
    (total, available.or(total))
}

#[cfg(any(target_os = "linux", test))]
fn parse_meminfo_bytes(rest: &str) -> Option<u64> {
    let mut parts = rest.split_whitespace();
    let value = parts.next()?.parse::<u64>().ok()?;
    if value == 0 {
        return None;
    }
    let multiplier = match parts.next() {
        None | Some("kB" | "KB" | "KiB") => 1024u64,
        Some("B") => 1u64,
        Some("mB" | "MB" | "MiB") => 1024u64 * 1024,
        Some("gB" | "GB" | "GiB") => 1024u64 * 1024 * 1024,
        Some(_) => return None,
    };
    value.checked_mul(multiplier)
}

/// Extract the unified cgroup v2 relative path (`0::<path>`) from `/proc/self/cgroup`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v2_relative_path(proc_self_cgroup: &str) -> Option<&str> {
    for line in proc_self_cgroup.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_linux() -> SystemMemory {
    use std::path::{Path, PathBuf};

    let root = Path::new("/sys/fs/cgroup");
    let mut cgroup_limit = crate::fs::read_text(&root.join("memory.max"), MAX_PROC_SYS_BYTES)
        .ok()
        .as_deref()
        .and_then(parse_cgroup_v2_memory_max);
    let mut deepest_v2_dir = root.to_path_buf();

    if let Ok(proc_cg) = crate::fs::read_text(Path::new("/proc/self/cgroup"), MAX_PROC_SYS_BYTES)
        && let Some(rel) = parse_cgroup_v2_relative_path(&proc_cg)
    {
        let rel = rel.trim_start_matches('/');
        if !rel.is_empty() {
            let mut dir = PathBuf::from(root);
            for component in Path::new(rel).components() {
                if let std::path::Component::Normal(part) = component {
                    dir.push(part);
                    if let Some(limit) =
                        crate::fs::read_text(&dir.join("memory.max"), MAX_PROC_SYS_BYTES)
                            .ok()
                            .as_deref()
                            .and_then(parse_cgroup_v2_memory_max)
                    {
                        cgroup_limit = Some(cgroup_limit.map_or(limit, |prev| prev.min(limit)));
                    }
                }
            }
            deepest_v2_dir = dir;
        }
    }

    let mut cgroup_current =
        crate::fs::read_text(&deepest_v2_dir.join("memory.current"), MAX_PROC_SYS_BYTES)
            .ok()
            .as_deref()
            .and_then(parse_cgroup_usage_bytes);

    if cgroup_limit.is_none() {
        let v1_limit = crate::fs::read_text(
            Path::new("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
            MAX_PROC_SYS_BYTES,
        )
        .ok()
        .as_deref()
        .and_then(parse_cgroup_v1_memory_limit);
        if v1_limit.is_some() {
            cgroup_limit = v1_limit;
            cgroup_current = crate::fs::read_text(
                Path::new("/sys/fs/cgroup/memory/memory.usage_in_bytes"),
                MAX_PROC_SYS_BYTES,
            )
            .ok()
            .as_deref()
            .and_then(parse_cgroup_usage_bytes)
            .or(cgroup_current);
        }
    }

    let (host_total, host_available) =
        crate::fs::read_text(Path::new("/proc/meminfo"), MAX_PROC_SYS_BYTES)
            .ok()
            .map_or((None, None), |raw| parse_proc_meminfo(&raw));

    SystemMemory::from_parts(host_total, host_available, cgroup_limit, cgroup_current)
}

#[cfg(target_os = "macos")]
fn detect_macos_memsize() -> Option<u64> {
    let out = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|&bytes| bytes > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn parsers_handle_cgroup_v1_v2_and_proc_meminfo() {
        assert_eq!(parse_cgroup_v2_memory_max("max\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("0\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("536870912\n"), Some(512 * MIB));
        assert_eq!(parse_cgroup_v1_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_v1_memory_limit("268435456\n"), Some(256 * MIB));
        assert_eq!(parse_cgroup_usage_bytes("134217728\n"), Some(128 * MIB));
        assert_eq!(
            parse_cgroup_v2_relative_path("0::/kubepods.slice/pod123\n"),
            Some("/kubepods.slice/pod123")
        );
        assert_eq!(
            parse_cgroup_v2_relative_path("1:memory:/docker/abc\n"),
            None
        );
        assert_eq!(
            parse_proc_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n"),
            (Some(16_384_000 * 1024), Some(8_192_000 * 1024))
        );
        assert_eq!(
            parse_proc_meminfo("MemTotal: 4194304 kB\n"),
            (Some(4 * GIB), Some(4 * GIB))
        );
        assert_eq!(parse_proc_meminfo("Buffers: 100 kB\n"), (None, None));
    }

    #[test]
    fn from_parts_clamps_total_and_available_by_cgroup_and_host() {
        let host_only = SystemMemory::from_parts(Some(16 * GIB), Some(10 * GIB), None, None);
        assert_eq!(host_only.total_bytes, 16 * GIB);
        assert_eq!(host_only.available_bytes, 10 * GIB);

        let cg_bounded =
            SystemMemory::from_parts(Some(64 * GIB), Some(40 * GIB), Some(4 * GIB), Some(GIB));
        assert_eq!(cg_bounded.total_bytes, 4 * GIB);
        assert_eq!(cg_bounded.available_bytes, 3 * GIB);

        let host_tight = SystemMemory::from_parts(
            Some(64 * GIB),
            Some(512 * MIB),
            Some(4 * GIB),
            Some(256 * MIB),
        );
        assert_eq!(host_tight.total_bytes, 4 * GIB);
        assert_eq!(host_tight.available_bytes, 512 * MIB);

        let empty = SystemMemory::from_parts(None, None, None, None);
        assert_eq!(empty.total_bytes, 0);
        assert_eq!(empty.available_bytes, 0);
    }

    #[test]
    fn detect_returns_nonzero_host_memory_on_supported_unix() {
        let mem = detect();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert!(mem.total_bytes > 0);
            assert!(mem.available_bytes > 0);
            assert!(mem.available_bytes <= mem.total_bytes);
            assert!(mem.host_total_bytes.is_some());
        }
        let _ = mem;
    }
}
