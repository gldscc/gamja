//! System memory detection (Linux cgroup v2/v1 + `/proc/meminfo`, non-Linux Unix physical RAM)
//! and automatic `Limits` budget calculation.
//!
//! On Linux this entire module is `forbid(unsafe_code)` via `pub mod budget` in `lib.rs`.
//! On non-Linux Unix hosts, `unsafe` is strictly isolated inside the single leaf syscall helper
//! while all parsing and policy functions remain `forbid(unsafe_code)`.

use super::Limits;

/// Minimum automatic memory budget floor (20 MiB) unless a container cgroup enforces less.
pub const MIN_AUTO_MEMORY_BYTES: usize = 20 * 1024 * 1024;

/// Default automatic soft ceiling (2 GiB) for uncapped bare-metal / VM hosts.
pub const MAX_AUTO_HOST_MEMORY_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Linux cgroup v1 reports sentinel values near `i64::MAX` when no limit is configured.
#[cfg(any(target_os = "linux", test))]
const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 60;

/// Detected system and container memory bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMemory {
    /// Effective finite container cgroup memory limit (v2 or v1), if constrained.
    pub cgroup_limit_bytes: Option<u64>,
    /// Host available memory (Linux `/proc/meminfo` `MemAvailable`, falling back to `MemTotal`)
    /// or physical RAM on non-Linux Unix systems.
    pub host_memory_bytes: Option<u64>,
}

#[forbid(unsafe_code)]
impl SystemMemory {
    /// Tighter effective ceiling between cgroup limit and host memory.
    pub fn effective_limit_bytes(&self) -> Option<u64> {
        match (self.cgroup_limit_bytes, self.host_memory_bytes) {
            (Some(cg), Some(host)) => Some(cg.min(host)),
            (Some(cg), None) => Some(cg),
            (None, Some(host)) => Some(host),
            (None, None) => None,
        }
    }

    /// Compute the automatic `Limits::memory_bytes` budget from detected system memory:
    /// - Cgroup-constrained container: 65% of effective limit (`O_DIRECT` avoids hidden OS page cache).
    /// - Uncapped host: 25% of available/physical RAM, soft-capped at 2 GiB.
    /// - Floored at `MIN_AUTO_MEMORY_BYTES` (20 MiB), unless the effective limit itself is
    ///   smaller than 20 MiB, in which case it clamps down safely to `Limits::min_memory_bytes()`.
    pub fn auto_budget_bytes(&self) -> usize {
        let min_valid = Limits::min_memory_bytes() as u64;
        let min_auto = MIN_AUTO_MEMORY_BYTES as u64;
        let max_host = MAX_AUTO_HOST_MEMORY_BYTES as u64;

        let raw = match (self.cgroup_limit_bytes, self.host_memory_bytes) {
            (Some(cg), host) => {
                let effective = host.map_or(cg, |h| cg.min(h));
                let scaled = (u128::from(effective) * 65 / 100) as u64;
                if effective >= min_auto {
                    scaled.max(min_auto).min(effective)
                } else {
                    scaled.max(min_valid)
                }
            }
            (None, Some(host)) => {
                let scaled = (host / 4).min(max_host);
                if host >= min_auto {
                    scaled.max(min_auto)
                } else {
                    scaled.max(min_valid)
                }
            }
            (None, None) => min_auto,
        };

        let clamped = usize::try_from(raw).unwrap_or(usize::MAX);
        let aligned = clamped - (clamped % crate::PAGE_BYTES);
        aligned.max(Limits::min_memory_bytes())
    }
}

/// Parse Linux cgroup v2 `memory.max` content, ignoring `"max"` and invalid/zero entries.
#[forbid(unsafe_code)]
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v2_memory_max(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&bytes| bytes > 0)
}

/// Parse Linux cgroup v1 `memory.limit_in_bytes` content, ignoring unlimited sentinels (`>= 1 << 60`).
#[forbid(unsafe_code)]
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

/// Parse Linux `/proc/meminfo`, preferring `MemAvailable` and falling back to `MemTotal`.
#[forbid(unsafe_code)]
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_meminfo(content: &str) -> Option<u64> {
    let mut available: Option<u64> = None;
    let mut total: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = parse_meminfo_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_meminfo_bytes(rest);
        }
    }
    available.or(total)
}

#[forbid(unsafe_code)]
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
#[forbid(unsafe_code)]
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

/// Detect the current system's effective memory bounds.
#[forbid(unsafe_code)]
pub(crate) fn detect_system_memory() -> SystemMemory {
    #[cfg(target_os = "linux")]
    {
        detect_linux_system_memory()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        SystemMemory {
            cgroup_limit_bytes: None,
            host_memory_bytes: detect_non_linux_physical_memory_bytes(),
        }
    }
    #[cfg(not(unix))]
    {
        SystemMemory::default()
    }
}

#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
fn detect_linux_system_memory() -> SystemMemory {
    use std::path::{Path, PathBuf};

    let root = Path::new("/sys/fs/cgroup");
    let mut cgroup_limit = std::fs::read_to_string(root.join("memory.max"))
        .ok()
        .as_deref()
        .and_then(parse_cgroup_v2_memory_max);

    if let Ok(proc_cg) = std::fs::read_to_string("/proc/self/cgroup")
        && let Some(rel) = parse_cgroup_v2_relative_path(&proc_cg)
    {
        let rel = rel.trim_start_matches('/');
        if !rel.is_empty() {
            let mut dir = PathBuf::from(root);
            for component in Path::new(rel).components() {
                if let std::path::Component::Normal(part) = component {
                    dir.push(part);
                    if let Some(limit) = std::fs::read_to_string(dir.join("memory.max"))
                        .ok()
                        .as_deref()
                        .and_then(parse_cgroup_v2_memory_max)
                    {
                        cgroup_limit = Some(cgroup_limit.map_or(limit, |prev| prev.min(limit)));
                    }
                }
            }
        }
    }

    if cgroup_limit.is_none() {
        cgroup_limit = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
            .ok()
            .as_deref()
            .and_then(parse_cgroup_v1_memory_limit);
    }

    let host_memory_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .as_deref()
        .and_then(parse_proc_meminfo);

    SystemMemory {
        cgroup_limit_bytes: cgroup_limit,
        host_memory_bytes,
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn detect_non_linux_physical_memory_bytes() -> Option<u64> {
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    let mut memsize: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: `mib` has length 2 (`CTL_HW`, `HW_MEMSIZE`), `memsize` is a valid writable `u64`
    // buffer whose byte length is passed in `len`, and `newp` is null (`newlen == 0`) for a
    // read-only sysctl query.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            (&raw mut memsize).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of::<u64>() && memsize > 0 {
        Some(memsize)
    } else {
        None
    }
}

#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
#[allow(unsafe_code)]
fn detect_non_linux_physical_memory_bytes() -> Option<u64> {
    // SAFETY: `sysconf` with `_SC_PHYS_PAGES` and `_SC_PAGESIZE` is a thread-safe,
    // read-only POSIX/Unix query taking no pointers.
    let (pages, page_size) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    if pages > 0 && page_size > 0 {
        (pages as u64).checked_mul(page_size as u64)
    } else {
        None
    }
}

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn auto_sizing_policy_covers_cgroup_floor_clamp_and_host_ceiling() {
        // 1. cgroup v2, cgroup v1, and /proc/meminfo parsers.
        assert_eq!(parse_cgroup_v2_memory_max("max\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("0\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("536870912\n"), Some(512 * MIB));
        assert_eq!(parse_cgroup_v1_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_v1_memory_limit("268435456\n"), Some(256 * MIB));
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
            Some(8_192_000 * 1024)
        );
        assert_eq!(parse_proc_meminfo("MemTotal: 4194304 kB\n"), Some(4 * GIB));
        assert_eq!(parse_proc_meminfo("Buffers: 100 kB\n"), None);

        // 2. Policy matrix: cgroup %, overcommit, 20 MiB floor, sub-20 MiB & tiny clamp, host 25% & 2 GiB ceiling.
        let container_512m = SystemMemory {
            cgroup_limit_bytes: Some(512 * MIB),
            host_memory_bytes: Some(32 * GIB),
        };
        assert_eq!(
            container_512m.auto_budget_bytes(),
            ((512 * MIB * 65 / 100) as usize) & !4095
        );
        Limits::from_system_memory(container_512m)
            .validate()
            .unwrap();

        let container_4g = SystemMemory {
            cgroup_limit_bytes: Some(4 * GIB),
            host_memory_bytes: Some(64 * GIB),
        };
        assert!(container_4g.auto_budget_bytes() > MAX_AUTO_HOST_MEMORY_BYTES);
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: Some(64 * GIB),
                host_memory_bytes: Some(GIB),
            }
            .auto_budget_bytes(),
            ((GIB * 65 / 100) as usize) & !4095
        );
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: Some(24 * MIB),
                host_memory_bytes: Some(16 * GIB),
            }
            .auto_budget_bytes(),
            MIN_AUTO_MEMORY_BYTES
        );
        let budget_16m = SystemMemory {
            cgroup_limit_bytes: Some(16 * MIB),
            host_memory_bytes: Some(16 * GIB),
        }
        .auto_budget_bytes();
        assert!(budget_16m < MIN_AUTO_MEMORY_BYTES && budget_16m >= Limits::min_memory_bytes());
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: Some(2 * MIB),
                host_memory_bytes: Some(16 * GIB),
            }
            .auto_budget_bytes(),
            Limits::min_memory_bytes()
        );
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: None,
                host_memory_bytes: Some(32 * GIB),
            }
            .auto_budget_bytes(),
            MAX_AUTO_HOST_MEMORY_BYTES
        );
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: None,
                host_memory_bytes: Some(4 * GIB),
            }
            .auto_budget_bytes(),
            GIB as usize
        );
        assert_eq!(
            SystemMemory {
                cgroup_limit_bytes: None,
                host_memory_bytes: Some(64 * MIB),
            }
            .auto_budget_bytes(),
            MIN_AUTO_MEMORY_BYTES
        );
        assert_eq!(
            SystemMemory::default().auto_budget_bytes(),
            MIN_AUTO_MEMORY_BYTES
        );

        // 3. Live host detection yields valid limits.
        let detected = Limits::detect_system_memory();
        #[cfg(unix)]
        assert!(detected.host_memory_bytes.is_some());
        let limits = Limits::from_system();
        limits.validate().unwrap();
        assert!(limits.memory_bytes >= Limits::min_memory_bytes());
    }
}
