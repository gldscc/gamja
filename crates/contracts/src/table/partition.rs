//! Partition ID, range, and deterministic binary-search directory snapshot routing.

use super::schema::{MAX_BOUNDARY_BYTES, MAX_PARTITIONS_PER_TABLE, TableId};
pub use crate::shared_ids::ReplicaGroupId;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// Nonzero logical partition identifier within a table.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct PartitionId(pub u64);

impl PartitionId {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument(
                "partition ID must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for PartitionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Half-open partition key range `[start_key, end_key)` owned by one replication group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionRange {
    pub id: PartitionId,
    pub table_id: TableId,
    pub start_key: Vec<u8>,
    pub end_key: Option<Vec<u8>>,
    pub group_id: ReplicaGroupId,
    pub epoch: u64,
}

impl PartitionRange {
    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        self.table_id.validate()?;
        self.group_id.validate()?;
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "partition epoch must be nonzero".into(),
            ));
        }
        if self.start_key.len() > MAX_BOUNDARY_BYTES {
            return Err(Error::InvalidArgument(
                "partition start_key exceeds 2048 bytes".into(),
            ));
        }
        if let Some(end) = &self.end_key {
            if end.len() > MAX_BOUNDARY_BYTES {
                return Err(Error::InvalidArgument(
                    "partition end_key exceeds 2048 bytes".into(),
                ));
            }
            if self.start_key.as_slice() >= end.as_slice() {
                return Err(Error::InvalidArgument(
                    "partition start_key must be strictly less than end_key".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn contains(&self, pk_bytes: &[u8]) -> bool {
        pk_bytes >= self.start_key.as_slice()
            && self
                .end_key
                .as_ref()
                .is_none_or(|end| pk_bytes < end.as_slice())
    }
}

/// Contiguous, epoch-fenced partition map for a single table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionDirectorySnapshot {
    pub table_id: TableId,
    pub epoch: u64,
    pub partitions: Vec<PartitionRange>,
}

impl PartitionDirectorySnapshot {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "partition directory epoch must be nonzero".into(),
            ));
        }
        if self.partitions.is_empty() || self.partitions.len() > MAX_PARTITIONS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "partition directory count must be within 1..=4096".into(),
            ));
        }
        let mut seen_ids = HashSet::with_capacity(self.partitions.len());
        for (idx, part) in self.partitions.iter().enumerate() {
            part.validate()?;
            if part.table_id != self.table_id {
                return Err(Error::InvalidArgument(
                    "partition range table_id mismatches directory table_id".into(),
                ));
            }
            if !seen_ids.insert(part.id) {
                return Err(Error::InvalidArgument(
                    "duplicate partition ID in directory snapshot".into(),
                ));
            }
            if idx == 0 && !part.start_key.is_empty() {
                return Err(Error::InvalidArgument(
                    "first partition range must start at empty key".into(),
                ));
            }
            if idx > 0 && self.partitions[idx - 1].end_key.as_deref() != Some(&part.start_key) {
                return Err(Error::InvalidArgument(
                    "partition ranges must be contiguous and non-overlapping".into(),
                ));
            }
        }
        if self
            .partitions
            .last()
            .is_some_and(|last| last.end_key.is_some())
        {
            return Err(Error::InvalidArgument(
                "final partition range must be unbounded (end_key = None)".into(),
            ));
        }
        Ok(())
    }

    /// Deterministically route an encoded partition key in `O(log P)` via binary search.
    pub fn locate(&self, pk_bytes: &[u8]) -> Result<&PartitionRange> {
        if self.partitions.is_empty() {
            return Err(Error::InvalidArgument(
                "partition directory is empty".into(),
            ));
        }
        let idx = self
            .partitions
            .partition_point(|part| part.start_key.as_slice() <= pk_bytes);
        if idx == 0 {
            return Err(Error::NotFound);
        }
        let candidate = &self.partitions[idx - 1];
        if candidate.contains(pk_bytes) {
            Ok(candidate)
        } else {
            Err(Error::NotFound)
        }
    }
}
