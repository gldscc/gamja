//! Shared Pool capacity and placement. Callers publish only after the shard has moved.
#![forbid(unsafe_code)]
pub mod hierarchy;
mod plan;
pub mod policy;
mod publication;
mod rank;
pub mod replication;
mod scope;
pub use hierarchy::{ClusterMap, HierarchicalTree, MAX_TREE_RETRIES};
use model::{ChunkId, Error, Result};
pub use policy::{MediaClass, PlacementPolicy, TierRole, default_primary_affinity};
pub use publication::{PublishedOwner, publish_owner, read_publication};
pub use rank::{MAX_WEIGHT, block_key, score};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_POOLS: usize = 128;
const MAX_UNITS: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageKind {
    #[serde(rename = "s3")]
    ObjectRange,
    #[serde(rename = "nfs")]
    Filesystem,
    #[serde(rename = "block")]
    BlockStripe,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct UnitId {
    #[serde(rename = "protocol")]
    pub kind: StorageKind,
    pub resource: String,
    pub shard: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pool: String,
    pub epoch: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    id: UnitId,
    bytes: u64,
    current: Option<Owner>,
    /// Stable zero-based stripe position for a CSI volume.
    lane: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pool: String,
    node: String,
    /// Stable physical device identities for all members of the Store.
    #[serde(default)]
    backing_devices: Vec<String>,
    capacity_bytes: u64,
    unavailable_bytes: u64,
    protocols: Vec<StorageKind>,
    #[serde(default = "unit_weight")]
    weight: u8,
    #[serde(default)]
    block_shards: BTreeSet<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    revision: u64,
    pools: Vec<Target>,
    units: Vec<Unit>,
    #[serde(default)]
    drain_nodes: BTreeSet<String>,
    #[serde(default)]
    drain_stores: BTreeSet<String>,
    growth: Option<Growth>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Growth {
    #[serde(default)]
    joining_nodes: BTreeSet<String>,
    #[serde(default)]
    joining_stores: BTreeSet<String>,
    max_move_bytes: u64,
}

const fn unit_weight() -> u8 {
    1
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub revision: u64,
    pub changes: Vec<Change>,
    /// Backing identities for Store-scoped transfers, listed once per Store.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub backing_devices: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub growth: bool,
}

#[derive(Debug, Serialize)]
pub struct Change {
    pub id: UnitId,
    pub bytes: u64,
    pub source: Option<Owner>,
    pub target: Owner,
    target_node: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub store_scoped: bool,
}

#[derive(Default)]
struct NodeCapacity {
    capacity: u64,
    reserved: u64,
}

impl UnitId {
    fn rank_key(&self, lane: Option<u32>) -> ChunkId {
        if self.kind == StorageKind::BlockStripe {
            // CSI grows a stable stripe lane. Older drain inventories identify
            // a stripe by the shard ID that its data follows.
            if let Ok(volume) = pool_id(&self.resource) {
                return block_key(volume, lane.unwrap_or(self.shard));
            }
        }
        let mut input = Vec::with_capacity(1 + 4 + self.resource.len());
        input.push(match self.kind {
            StorageKind::ObjectRange => b's',
            StorageKind::Filesystem => b'n',
            StorageKind::BlockStripe => b'b',
        });
        input.extend_from_slice(&self.shard.to_be_bytes());
        input.extend_from_slice(self.resource.as_bytes());
        ChunkId::from_bytes(&input)
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn pool_id(id: &str) -> Result<[u8; 16]> {
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && let Ok(value) = u128::from_str_radix(id, 16)
        && value != 0
    {
        return Ok(value.to_be_bytes());
    }
    Err(Error::InvalidArgument(
        "Pool ID must be 32 lowercase hexadecimal digits and nonzero",
    ))
}

pub fn plan_file(path: &Path) -> Result<Plan> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    plan_bytes(&bytes)
}

pub fn plan_bytes(bytes: &[u8]) -> Result<Plan> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(Error::InvalidArgument("placement inventory exceeds 1 MiB"));
    }
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid placement inventory JSON"))?;
    request.plan()
}

pub fn plan_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_file(path)?).map_err(|error| Error::Backend(Box::new(error)))
}

#[cfg(test)]
mod tests;
