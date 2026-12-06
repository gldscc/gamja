//! System memory budget policy backed by [`model::sys_mem`].

#![forbid(unsafe_code)]

use super::Limits;

/// Minimum automatic memory budget floor (20 MiB) unless a container cgroup enforces less.
pub const MIN_AUTO_MEMORY_BYTES: usize = 20 * 1024 * 1024;

/// Default automatic soft ceiling (2 GiB) for uncapped bare-metal / VM hosts.
pub const MAX_AUTO_HOST_MEMORY_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Detected system and container memory bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMemory {
    /// Effective finite container cgroup memory limit (v2 or v1), if constrained.
    pub cgroup_limit_bytes: Option<u64>,
    /// Host available memory (Linux `/proc/meminfo` `MemAvailable`, falling back to `MemTotal`)
    /// or physical RAM on non-Linux Unix systems.
    pub host_memory_bytes: Option<u64>,
}

impl SystemMemory {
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

/// Detect the current system's effective memory bounds via [`model::sys_mem::detect`].
pub(crate) fn detect_system_memory() -> SystemMemory {
    let mem = model::sys_mem::detect();
    SystemMemory {
        cgroup_limit_bytes: mem.cgroup_limit_bytes,
        host_memory_bytes: mem.host_available_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn auto_sizing_policy_covers_cgroup_floor_clamp_and_host_ceiling() {
        let sys = |cg: Option<u64>, host: Option<u64>| SystemMemory {
            cgroup_limit_bytes: cg,
            host_memory_bytes: host,
        };
        let c512 = sys(Some(512 * MIB), Some(32 * GIB));
        assert_eq!(
            c512.auto_budget_bytes(),
            ((512 * MIB * 65 / 100) as usize) & !4095
        );
        Limits::from_system_memory(c512).validate().unwrap();
        assert!(
            sys(Some(4 * GIB), Some(64 * GIB)).auto_budget_bytes() > MAX_AUTO_HOST_MEMORY_BYTES
        );
        for (cg, host, expected) in [
            (
                Some(64 * GIB),
                Some(GIB),
                ((GIB * 65 / 100) as usize) & !4095,
            ),
            (Some(24 * MIB), Some(16 * GIB), MIN_AUTO_MEMORY_BYTES),
            (Some(2 * MIB), Some(16 * GIB), Limits::min_memory_bytes()),
            (None, Some(32 * GIB), MAX_AUTO_HOST_MEMORY_BYTES),
            (None, Some(4 * GIB), GIB as usize),
            (None, Some(64 * MIB), MIN_AUTO_MEMORY_BYTES),
            (None, None, MIN_AUTO_MEMORY_BYTES),
        ] {
            assert_eq!(sys(cg, host).auto_budget_bytes(), expected);
        }
        let b16 = sys(Some(16 * MIB), Some(16 * GIB)).auto_budget_bytes();
        assert!(b16 < MIN_AUTO_MEMORY_BYTES && b16 >= Limits::min_memory_bytes());

        let detected = Limits::detect_system_memory();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(detected.host_memory_bytes.is_some());
        let _ = detected;
        let limits = Limits::from_system();
        limits.validate().unwrap();
        assert!(limits.memory_bytes >= Limits::min_memory_bytes());
    }
}
