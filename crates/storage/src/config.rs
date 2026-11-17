//! Historical planning values, not admission control or an enforced RSS limit.
//! The idle 30 MB requirement still needs structural implementation and measurement.

use std::{error::Error, fmt};

pub const MIB: usize = 1024 * 1024;

/// Planned allocations, not an allocator or an enforced RSS limit.
#[derive(Debug, Clone)]
pub struct MemoryBudget {
    pub total_bytes: usize,
    pub metadata_cache_bytes: usize,
    pub io_buffer_bytes: usize,
    pub staging_bytes: usize,
    pub worker_bytes: usize,
    pub reserve_bytes: usize,
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self {
            total_bytes: 512 * MIB,
            metadata_cache_bytes: 192 * MIB,
            io_buffer_bytes: 64 * MIB,
            staging_bytes: 64 * MIB,
            worker_bytes: 64 * MIB,
            reserve_bytes: 128 * MIB,
        }
    }
}

/// Provisional CDC parameters; chunking itself is a later milestone.
#[derive(Debug, Clone)]
pub struct ChunkingConfig {
    pub min_bytes: usize,
    pub target_bytes: usize,
    pub max_bytes: usize,
    pub max_in_flight: usize,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self {
            min_bytes: 16 * 1024,
            target_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
            max_in_flight: 4,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub memory: MemoryBudget,
    pub chunking: ChunkingConfig,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError(&'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for ConfigError {}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let m = &self.memory;
        let allocations = [
            m.metadata_cache_bytes,
            m.io_buffer_bytes,
            m.staging_bytes,
            m.worker_bytes,
            m.reserve_bytes,
        ];
        if m.total_bytes == 0 || allocations.contains(&0) {
            return Err(ConfigError("memory budgets must be nonzero"));
        }
        let allocated = allocations
            .into_iter()
            .try_fold(0usize, usize::checked_add)
            .ok_or(ConfigError("memory budget sum overflow"))?;
        if allocated > m.total_bytes {
            return Err(ConfigError("planned memory exceeds total budget"));
        }
        let c = &self.chunking;
        if c.min_bytes == 0 || c.min_bytes > c.target_bytes || c.target_bytes > c.max_bytes {
            return Err(ConfigError(
                "chunk sizes must satisfy 0 < min <= target <= max",
            ));
        }
        if c.max_in_flight == 0 {
            return Err(ConfigError("chunk concurrency must be nonzero"));
        }
        let raw_bytes = c
            .max_bytes
            .checked_mul(c.max_in_flight)
            .ok_or(ConfigError("in-flight chunk size overflow"))?;
        if raw_bytes > m.io_buffer_bytes {
            return Err(ConfigError("in-flight raw chunks exceed I/O buffer budget"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversubscribed_or_overflowing_budgets() {
        let mut config = Config::default();
        config.memory.total_bytes = MIB;
        assert!(config.validate().is_err());
        config.memory.total_bytes = usize::MAX;
        config.memory.metadata_cache_bytes = usize::MAX;
        assert_eq!(
            config.validate(),
            Err(ConfigError("memory budget sum overflow"))
        );
    }

    #[test]
    fn rejects_invalid_chunk_sizes_and_concurrency() {
        let mut config = Config::default();
        config.chunking.target_bytes = config.chunking.max_bytes + 1;
        assert!(config.validate().is_err());
        config = Config::default();
        config.chunking.max_in_flight = 0;
        assert!(config.validate().is_err());
        config.chunking.max_in_flight = usize::MAX;
        assert!(config.validate().is_err());
        config = Config::default();
        config.memory.io_buffer_bytes = 1;
        assert!(config.validate().is_err());
    }
}
