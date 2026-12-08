//! Host and container cgroup v1/v2 memory detection (strictly `#![forbid(unsafe_code)]`).

#[cfg(any(target_os = "linux", test))]
use std::borrow::Cow;
#[cfg(any(target_os = "linux", test))]
use std::path::{Component, Path, PathBuf};

/// Linux cgroup v1 reports sentinel values near `i64::MAX` when no limit is configured.
#[cfg(any(target_os = "linux", test))]
const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 60;

#[cfg(any(target_os = "linux", test))]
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

/// Validate that a Linux cgroup or mount path is absolute, NUL-free, and free of `.`/`..` traversal.
#[cfg(any(target_os = "linux", test))]
fn is_safe_cgroup_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') {
        return false;
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    Path::new(path)
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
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

/// Extract the cgroup v1 `memory` controller path from `/proc/self/cgroup`.
///
/// Handles single (`4:memory:/...`) and co-mounted (`4:cpu,memory:/...`) v1 entries,
/// ignores unified v2 (`0::/...`) lines, and rejects unsafe or non-absolute paths.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v1_memory_path(proc_self_cgroup: &str) -> Option<&str> {
    for line in proc_self_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy_id), Some(controllers), Some(raw_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let hierarchy_id = hierarchy_id.trim();
        let controllers = controllers.trim();
        let raw_path = raw_path.trim();
        if hierarchy_id.is_empty() || hierarchy_id == "0" || controllers.is_empty() {
            continue;
        }
        if controllers.split(',').any(|ctrl| ctrl == "memory") {
            return is_safe_cgroup_path(raw_path).then_some(raw_path);
        }
    }
    None
}

/// Parse `hierarchical_memory_limit` from a cgroup v1 `memory.stat` file.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v1_hierarchical_memory_limit(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_ascii_whitespace();
        if parts.next() == Some("hierarchical_memory_limit") {
            return parts.next().and_then(parse_cgroup_v1_memory_limit);
        }
    }
    None
}

/// Parsed cgroup v1 `memory` mount entry from `/proc/self/mountinfo`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CgroupV1Mount {
    pub(crate) root: String,
    pub(crate) mount_point: PathBuf,
}

/// Decode the 4 octal escapes emitted by Linux `proc_mountinfo` (`mangle_path`).
#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo_field(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('\\') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let decoded = match after.get(..4) {
            Some("\\040") => Some(' '),
            Some("\\011") => Some('\t'),
            Some("\\012") => Some('\n'),
            Some("\\134") => Some('\\'),
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[4..];
        } else {
            out.push('\\');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Parse all valid cgroup v1 `memory` controller mounts from `/proc/self/mountinfo`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v1_memory_mounts(mountinfo: &str) -> Vec<CgroupV1Mount> {
    let mut mounts = Vec::new();
    for line in mountinfo.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (_id, _parent, _dev) = match (fields.next(), fields.next(), fields.next()) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => continue,
        };
        let (Some(raw_root), Some(raw_mount_point), Some(_mount_opts)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !fields.by_ref().any(|field| field == "-") {
            continue;
        }
        let (Some(fs_type), Some(_source), Some(super_opts)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if fs_type != "cgroup" || !super_opts.split(',').any(|opt| opt == "memory") {
            continue;
        }
        let root = unescape_mountinfo_field(raw_root);
        let mount_point = unescape_mountinfo_field(raw_mount_point);
        if !is_safe_cgroup_path(&root) || !is_safe_cgroup_path(&mount_point) {
            continue;
        }
        mounts.push(CgroupV1Mount {
            root: root.into_owned(),
            mount_point: PathBuf::from(mount_point.as_ref()),
        });
    }
    mounts
}

/// Strip a cgroup v1 mount `root` prefix from a `/proc/self/cgroup` `cgroup_path`,
/// returning the relative subpath under `mount_point` without duplicating prefixes.
#[cfg(any(target_os = "linux", test))]
fn strip_cgroup_mount_root<'a>(mount_root: &str, cgroup_path: &'a str) -> Option<&'a str> {
    let trimmed_root = mount_root.trim_end_matches('/');
    if trimmed_root.is_empty() {
        return Some(cgroup_path.trim_start_matches('/'));
    }
    if cgroup_path == trimmed_root || cgroup_path == "/" {
        return Some("");
    }
    cgroup_path
        .strip_prefix(trimmed_root)
        .and_then(|rest| rest.strip_prefix('/'))
}

/// Resolve the cgroup v1 memory mount point and relative subpath for `cgroup_path`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_cgroup_v1_mount_and_rel<'a>(
    cgroup_path: &'a str,
    mountinfo: Option<&str>,
    default_mount_root: &Path,
) -> Option<(PathBuf, &'a str)> {
    if !is_safe_cgroup_path(cgroup_path) {
        return None;
    }
    if let Some(raw_mountinfo) = mountinfo {
        let mounts = parse_cgroup_v1_memory_mounts(raw_mountinfo);
        if !mounts.is_empty() {
            for mount in mounts {
                if let Some(rel) = strip_cgroup_mount_root(&mount.root, cgroup_path) {
                    return Some((mount.mount_point, rel));
                }
            }
            return None;
        }
    }
    Some((
        default_mount_root.to_path_buf(),
        cgroup_path.trim_start_matches('/'),
    ))
}

/// Resolve effective Linux cgroup v2 memory `(limit, current)` under `v2_root`.
#[cfg(any(target_os = "linux", test))]
fn detect_cgroup_v2_memory(
    v2_root: &Path,
    proc_self_cgroup: Option<&str>,
) -> (Option<u64>, Option<u64>) {
    let mut cgroup_limit = crate::fs::read_text(&v2_root.join("memory.max"), MAX_PROC_SYS_BYTES)
        .ok()
        .as_deref()
        .and_then(parse_cgroup_v2_memory_max);
    let mut deepest_v2_dir = v2_root.to_path_buf();

    if let Some(proc_cg) = proc_self_cgroup
        && let Some(rel) = parse_cgroup_v2_relative_path(proc_cg)
    {
        let rel = rel.trim_start_matches('/');
        if !rel.is_empty() {
            let mut dir = PathBuf::from(v2_root);
            for component in Path::new(rel).components() {
                if let Component::Normal(part) = component {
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

    let cgroup_current =
        crate::fs::read_text(&deepest_v2_dir.join("memory.current"), MAX_PROC_SYS_BYTES)
            .ok()
            .as_deref()
            .and_then(parse_cgroup_usage_bytes);
    (cgroup_limit, cgroup_current)
}

/// Resolve effective Linux cgroup v1 memory `(limit, usage)` for the current process.
///
/// Walks from the process's resolved cgroup directory up through every ancestor to the mount root,
/// taking the minimum finite `memory.limit_in_bytes` and combining it with `memory.stat`'s
/// `hierarchical_memory_limit` (which also captures limits on ancestors above a bind-mounted root).
/// Fails closed with `(None, None)` if the process cgroup directory cannot be resolved or does not exist.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn detect_cgroup_v1_memory(
    proc_self_cgroup: &str,
    proc_self_mountinfo: Option<&str>,
    default_mount_root: &Path,
) -> (Option<u64>, Option<u64>) {
    let Some(cgroup_path) = parse_cgroup_v1_memory_path(proc_self_cgroup) else {
        return (None, None);
    };
    let Some((mount_point, rel_path)) =
        resolve_cgroup_v1_mount_and_rel(cgroup_path, proc_self_mountinfo, default_mount_root)
    else {
        return (None, None);
    };

    let mut dirs = Vec::new();
    let mut current = mount_point;
    dirs.push(current.clone());
    if !rel_path.is_empty() {
        for component in Path::new(rel_path).components() {
            match component {
                Component::Normal(part) => {
                    current.push(part);
                    dirs.push(current.clone());
                }
                _ => return (None, None),
            }
        }
    }

    let Some(target_dir) = dirs.last() else {
        return (None, None);
    };
    if !target_dir.is_dir() {
        return (None, None);
    }

    let mut effective_limit: Option<u64> = None;
    for dir in dirs.iter().rev() {
        if let Some(limit) =
            crate::fs::read_text(&dir.join("memory.limit_in_bytes"), MAX_PROC_SYS_BYTES)
                .ok()
                .as_deref()
                .and_then(parse_cgroup_v1_memory_limit)
        {
            effective_limit = Some(effective_limit.map_or(limit, |prev| prev.min(limit)));
        }
    }

    if let Some(hier_limit) =
        crate::fs::read_text(&target_dir.join("memory.stat"), MAX_PROC_SYS_BYTES)
            .ok()
            .as_deref()
            .and_then(parse_cgroup_v1_hierarchical_memory_limit)
    {
        effective_limit = Some(effective_limit.map_or(hier_limit, |prev| prev.min(hier_limit)));
    }

    let Some(limit) = effective_limit else {
        return (None, None);
    };
    let usage = crate::fs::read_text(
        &target_dir.join("memory.usage_in_bytes"),
        MAX_PROC_SYS_BYTES,
    )
    .ok()
    .as_deref()
    .and_then(parse_cgroup_usage_bytes);
    (Some(limit), usage)
}

/// Filesystem paths probed during Linux host and cgroup memory detection.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct LinuxSysMemPaths<'a> {
    pub(crate) proc_self_cgroup: &'a Path,
    pub(crate) proc_self_mountinfo: &'a Path,
    pub(crate) proc_meminfo: &'a Path,
    pub(crate) cgroup_v2_root: &'a Path,
    pub(crate) default_v1_memory_root: &'a Path,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn detect_linux_with_paths(paths: &LinuxSysMemPaths<'_>) -> SystemMemory {
    let proc_cg = crate::fs::read_text(paths.proc_self_cgroup, MAX_PROC_SYS_BYTES).ok();

    let (mut cgroup_limit, mut cgroup_current) =
        detect_cgroup_v2_memory(paths.cgroup_v2_root, proc_cg.as_deref());

    if cgroup_limit.is_none()
        && let Some(proc_cg) = proc_cg.as_deref()
    {
        let mountinfo = crate::fs::read_text(paths.proc_self_mountinfo, MAX_PROC_SYS_BYTES).ok();
        let (v1_limit, v1_current) =
            detect_cgroup_v1_memory(proc_cg, mountinfo.as_deref(), paths.default_v1_memory_root);
        if v1_limit.is_some() {
            cgroup_limit = v1_limit;
            cgroup_current = v1_current;
        }
    }

    let (host_total, host_available) = crate::fs::read_text(paths.proc_meminfo, MAX_PROC_SYS_BYTES)
        .ok()
        .map_or((None, None), |raw| parse_proc_meminfo(&raw));

    SystemMemory::from_parts(host_total, host_available, cgroup_limit, cgroup_current)
}

#[cfg(target_os = "linux")]
fn detect_linux() -> SystemMemory {
    detect_linux_with_paths(&LinuxSysMemPaths {
        proc_self_cgroup: Path::new("/proc/self/cgroup"),
        proc_self_mountinfo: Path::new("/proc/self/mountinfo"),
        proc_meminfo: Path::new("/proc/meminfo"),
        cgroup_v2_root: Path::new("/sys/fs/cgroup"),
        default_v1_memory_root: Path::new("/sys/fs/cgroup/memory"),
    })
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
    use std::sync::atomic::{AtomicU64, Ordering};

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    const UNLIMITED_V1: &str = "9223372036854771712\n";

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "gamja-sys-mem-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("create parent dirs");
            }
            crate::fs::atomic_write(&full, content.as_bytes(), None).expect("write fixture file");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parsers_handle_cgroup_v1_v2_and_proc_meminfo() {
        assert_eq!(parse_cgroup_v2_memory_max("max\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("0\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("536870912\n"), Some(512 * MIB));
        assert_eq!(parse_cgroup_v1_memory_limit(UNLIMITED_V1), None);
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
    fn parse_cgroup_v1_memory_path_handles_controllers_and_rejects_unsafe_paths() {
        // Single memory controller and trailing newlines.
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/burstable/pod123\r\n"),
            Some("/kubepods/burstable/pod123")
        );
        // Co-mounted controllers (cpu,memory / memory,cpu / blkio,memory,cpuset).
        assert_eq!(
            parse_cgroup_v1_memory_path(
                "0::/kubepods.slice/pod123\n4:cpu,memory:/kubepods/burstable/pod123\n"
            ),
            Some("/kubepods/burstable/pod123")
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("2:memory,cpu:/docker/abc\n"),
            Some("/docker/abc")
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("3:blkio,memory,cpuset:/pod:42\n"),
            Some("/pod:42")
        );
        // Root membership.
        assert_eq!(parse_cgroup_v1_memory_path("11:memory:/\n"), Some("/"));
        // Malformed earlier lines do not prevent finding a valid memory line.
        assert_eq!(
            parse_cgroup_v1_memory_path("\nmalformed\n4:memory:/valid/path\n"),
            Some("/valid/path")
        );
        // v2-only or missing memory controller ignored.
        assert_eq!(
            parse_cgroup_v1_memory_path("0::/kubepods.slice/pod123\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("1:cpu:/a\n2:memory_extra:/b\n3:name=memory:/c\n"),
            None
        );
        // Unsafe paths rejected fail-closed.
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/../etc\n"),
            None
        );
        assert_eq!(parse_cgroup_v1_memory_path("4:memory:/..\n"), None);
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/./pod\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:kubepods/pod123\n"),
            None
        );
        assert_eq!(parse_cgroup_v1_memory_path("4:memory:\n"), None);
    }

    #[test]
    fn parse_and_resolve_cgroup_v1_mountinfo_strips_container_root_prefix() {
        let mountinfo = "\
29 24 0:26 / /sys/fs/cgroup/cpu rw,nosuid,nodev,noexec,relatime shared:7 - cgroup cgroup rw,cpu
30 24 0:27 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw
31 24 0:28 /docker/abc /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:9 master:2 - cgroup cgroup rw,cpu,memory
32 24 0:29 /unsafe/../root /sys/fs/cgroup/bad rw - cgroup cgroup rw,memory
malformed line without separator
";
        let mounts = parse_cgroup_v1_memory_mounts(mountinfo);
        assert_eq!(
            mounts,
            vec![CgroupV1Mount {
                root: "/docker/abc".to_owned(),
                mount_point: PathBuf::from("/sys/fs/cgroup/memory"),
            }]
        );

        let default_root = Path::new("/sys/fs/cgroup/memory");
        // Container child path strips mount root prefix without duplication.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/docker/abc/child", Some(mountinfo), default_root),
            Some((PathBuf::from("/sys/fs/cgroup/memory"), "child"))
        );
        // Exact match with mount root resolves to mount point root.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/docker/abc", Some(mountinfo), default_root),
            Some((PathBuf::from("/sys/fs/cgroup/memory"), ""))
        );
        // Cgroup-namespaced `/` resolves to mount point root.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/", Some(mountinfo), default_root),
            Some((PathBuf::from("/sys/fs/cgroup/memory"), ""))
        );
        // Boundary safety: `/docker/abcdef` does NOT match mount root `/docker/abc`.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/docker/abcdef", Some(mountinfo), default_root),
            None
        );
        // Path outside the mounted subtree fails closed.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/other/pod", Some(mountinfo), default_root),
            None
        );
        // Missing mountinfo falls back to default mount root with `/`.
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/kubepods/pod1", None, default_root),
            Some((PathBuf::from("/sys/fs/cgroup/memory"), "kubepods/pod1"))
        );
        // Octal-escaped space in mount point is decoded cleanly.
        let escaped_mi = "31 24 0:28 / /mnt/cg\\040mem rw - cgroup cgroup rw,memory\n";
        assert_eq!(
            resolve_cgroup_v1_mount_and_rel("/pod1", Some(escaped_mi), default_root),
            Some((PathBuf::from("/mnt/cg mem"), "pod1"))
        );
    }

    #[test]
    fn detect_cgroup_v1_unlimited_root_with_finite_child_returns_child_limit_and_usage() {
        let dir = TempDir::new("v1-child");
        let mount = dir.path().join("memory");
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("memory/memory.usage_in_bytes", &format!("{}\n", 8 * GIB));
        dir.write(
            "memory/kubepods/burstable/pod123/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/kubepods/burstable/pod123/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );

        let proc_cg = "4:cpu,memory:/kubepods/burstable/pod123\n";
        let (limit, usage) = detect_cgroup_v1_memory(proc_cg, None, &mount);
        assert_eq!(limit, Some(512 * MIB));
        assert_eq!(usage, Some(128 * MIB));
    }

    #[test]
    fn detect_cgroup_v1_walks_nested_ancestors_and_takes_minimum_finite_limit() {
        // Case 1: unlimited root -> finite parent (2 GiB) -> tighter child (512 MiB) => 512 MiB.
        let dir = TempDir::new("v1-nested-tighter-child");
        let mount = dir.path().join("memory");
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "memory/parent/memory.limit_in_bytes",
            &format!("{}\n", 2 * GIB),
        );
        dir.write(
            "memory/parent/child/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/parent/child/memory.usage_in_bytes",
            &format!("{}\n", 64 * MIB),
        );

        let proc_cg = "4:memory:/parent/child\n";
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            (Some(512 * MIB), Some(64 * MIB))
        );

        // Case 2: restrictive parent (512 MiB) < finite child (2 GiB) => 512 MiB.
        dir.write(
            "memory/parent/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/parent/child/memory.limit_in_bytes",
            &format!("{}\n", 2 * GIB),
        );
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            (Some(512 * MIB), Some(64 * MIB))
        );

        // Case 3: restrictive parent (512 MiB) + unlimited child => 512 MiB.
        dir.write("memory/parent/child/memory.limit_in_bytes", UNLIMITED_V1);
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            (Some(512 * MIB), Some(64 * MIB))
        );
    }

    #[test]
    fn detect_cgroup_v1_honors_mountinfo_prefix_stripping_and_hierarchical_memory_limit() {
        let dir = TempDir::new("v1-mountinfo-hier");
        let mount = dir.path().join("cg_mem");
        dir.write("cg_mem/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("cg_mem/child/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "cg_mem/child/memory.usage_in_bytes",
            &format!("{}\n", 96 * MIB),
        );
        dir.write(
            "cg_mem/child/memory.stat",
            &format!(
                "cache 4096\nhierarchical_memory_limit {}\nrss 8192\n",
                384 * MIB
            ),
        );

        let mountinfo = format!(
            "31 24 0:28 /docker/abc {} rw,nosuid - cgroup cgroup rw,memory\n",
            mount.display()
        );
        let proc_cg = "4:memory:/docker/abc/child\n";
        let unused_default = dir.path().join("unused_default");
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, Some(&mountinfo), &unused_default),
            (Some(384 * MIB), Some(96 * MIB))
        );

        // Unlimited sentinel in memory.stat is ignored when all limits are unlimited.
        dir.write(
            "cg_mem/child/memory.stat",
            &format!("hierarchical_memory_limit {UNLIMITED_V1}"),
        );
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, Some(&mountinfo), &unused_default),
            (None, None)
        );
    }

    #[test]
    fn detect_cgroup_v1_fails_closed_on_missing_child_dir_and_unparseable_files() {
        let dir = TempDir::new("v1-missing-child");
        let mount = dir.path().join("memory");
        // Even if root has a finite limit, a missing child directory must fail closed.
        dir.write("memory/memory.limit_in_bytes", &format!("{}\n", 4 * GIB));
        dir.write("memory/memory.usage_in_bytes", &format!("{}\n", GIB));

        let proc_cg = "4:memory:/kubepods/missing-pod\n";
        assert_eq!(detect_cgroup_v1_memory(proc_cg, None, &mount), (None, None));

        // Existing child with unparseable limit fails closed; valid limit + unparseable usage returns (Some(limit), None).
        dir.write(
            "memory/kubepods/bad-pod/memory.limit_in_bytes",
            "not-a-number\n",
        );
        dir.write("memory/kubepods/bad-pod/memory.usage_in_bytes", "garbage\n");
        assert_eq!(
            detect_cgroup_v1_memory("4:memory:/kubepods/bad-pod\n", None, &mount),
            (Some(4 * GIB), None)
        );

        // If root is also unlimited and child limit is unparseable, returns (None, None).
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        assert_eq!(
            detect_cgroup_v1_memory("4:memory:/kubepods/bad-pod\n", None, &mount),
            (None, None)
        );
    }

    #[test]
    fn detect_linux_with_paths_resolves_v1_child_limit_into_system_memory() {
        let dir = TempDir::new("linux-v1-e2e");
        let v2_root = dir.path().join("cgroup_v2");
        let v1_mount = dir.path().join("cgroup_v1_mem");
        dir.write(
            "proc/meminfo",
            "MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\n",
        );
        dir.write(
            "proc/cgroup",
            "1:name=systemd:/docker/abc\n4:memory:/docker/abc/worker\n",
        );
        dir.write(
            "proc/mountinfo",
            &format!(
                "31 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n",
                v1_mount.display()
            ),
        );
        dir.write("cgroup_v1_mem/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "cgroup_v1_mem/worker/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "cgroup_v1_mem/worker/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );

        let mem = detect_linux_with_paths(&LinuxSysMemPaths {
            proc_self_cgroup: &dir.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir.path().join("proc/mountinfo"),
            proc_meminfo: &dir.path().join("proc/meminfo"),
            cgroup_v2_root: &v2_root,
            default_v1_memory_root: &v1_mount,
        });
        assert_eq!(mem.host_total_bytes, Some(64 * GIB));
        assert_eq!(mem.host_available_bytes, Some(32 * GIB));
        assert_eq!(mem.cgroup_limit_bytes, Some(512 * MIB));
        assert_eq!(mem.cgroup_current_bytes, Some(128 * MIB));
        assert_eq!(mem.total_bytes, 512 * MIB);
        assert_eq!(mem.available_bytes, 384 * MIB);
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
