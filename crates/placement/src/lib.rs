//! Shared Pool capacity and placement. Callers publish only after the shard has moved.
#![forbid(unsafe_code)]
pub mod hierarchy;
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

impl Request {
    fn plan(mut self) -> Result<Plan> {
        if self.revision == 0
            || self.pools.is_empty()
            || self.pools.len() > MAX_POOLS
            || self.units.len() > MAX_UNITS
        {
            return Err(Error::InvalidArgument(
                "invalid placement inventory bounds or revision",
            ));
        }

        let mut usage = BTreeMap::new();
        let mut pool_ids = BTreeMap::new();
        let mut nodes = BTreeMap::<&str, NodeCapacity>::new();
        for target in &self.pools {
            pool_ids.insert(target.pool.as_str(), pool_id(&target.pool)?);
            let devices = &target.backing_devices;
            if !valid_id(&target.node)
                || devices.len() > MAX_POOLS
                || devices
                    .iter()
                    .enumerate()
                    .any(|(index, device)| !valid_id(device) || devices[..index].contains(device))
                || target.capacity_bytes == 0
                || target.unavailable_bytes > target.capacity_bytes
                || target.protocols.is_empty()
                || target.protocols.len() > 3
                || !(1..=MAX_WEIGHT).contains(&target.weight)
                || target.block_shards.len() > 128
                || target.block_shards.iter().any(|shard| *shard >= 65_536)
                || usage
                    .insert(target.pool.as_str(), target.unavailable_bytes)
                    .is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement Pool",
                ));
            }
            let node = nodes.entry(target.node.as_str()).or_default();
            node.capacity = node
                .capacity
                .checked_add(target.capacity_bytes)
                .ok_or(Error::InvalidArgument("node capacity exceeds 64-bit bytes"))?;
        }
        let pools: BTreeMap<_, _> = self.pools.iter().map(|p| (p.pool.as_str(), p)).collect();
        let draining_stores = scope::stores(&pools, &nodes, &self.drain_nodes, &self.drain_stores)?;
        let joining_stores = self
            .growth
            .as_ref()
            .map(|growth| {
                let stores = scope::stores(
                    &pools,
                    &nodes,
                    &growth.joining_nodes,
                    &growth.joining_stores,
                )?;
                if stores.is_empty()
                    || growth.max_move_bytes == 0
                    || !stores.is_disjoint(&draining_stores)
                {
                    return Err(Error::InvalidArgument(
                        "invalid growth membership or move budget",
                    ));
                }
                Ok(stores)
            })
            .transpose()?;
        let growth = self.growth.as_ref().zip(joining_stores.as_ref());
        let explicit_joining = self.growth.as_ref().map(|growth| &growth.joining_stores);

        let mut seen = BTreeSet::new();
        let mut lanes = BTreeSet::new();
        let mut stripes = BTreeMap::<String, scope::StripeReservations<'_>>::new();
        for unit in &self.units {
            if !valid_id(&unit.id.resource) || unit.bytes == 0 || !seen.insert(&unit.id) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement unit",
                ));
            }
            if self.growth.is_some()
                && unit.id.kind == StorageKind::BlockStripe
                && (unit.lane.is_none() || pool_id(&unit.id.resource).is_err())
            {
                return Err(Error::InvalidArgument(
                    "Block growth needs a valid volume ID and stripe lane",
                ));
            }
            if let Some(lane) = unit.lane
                && (unit.id.kind != StorageKind::BlockStripe
                    || lane > 1
                    || !lanes.insert((&unit.id.resource, lane)))
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate CSI stripe lane",
                ));
            }
            if let Some(current) = &unit.current {
                let target = pools
                    .get(current.pool.as_str())
                    .filter(|pool| pool.protocols.contains(&unit.id.kind))
                    .ok_or(Error::InvalidArgument(
                        "current owner is absent or incompatible",
                    ))?;
                if unit.id.kind == StorageKind::BlockStripe {
                    stripes
                        .entry(unit.id.resource.clone())
                        .or_default()
                        .reserve(target);
                }
                if current.epoch == 0 {
                    return Err(Error::InvalidArgument("owner epoch must be nonzero"));
                }
                let reserved =
                    usage
                        .get_mut(target.pool.as_str())
                        .ok_or(Error::InvalidArgument(
                            "current owner is absent or incompatible",
                        ))?;
                *reserved = reserved
                    .checked_add(unit.bytes)
                    .filter(|used| *used <= target.capacity_bytes)
                    .ok_or_else(|| {
                        Error::ResourceExhausted("current Pool reservations exceed capacity".into())
                    })?;
            }
        }
        drop((seen, lanes));
        for pool in &self.pools {
            // Every Pool's reservation is bounded by its share of this capacity.
            let node = nodes
                .get_mut(pool.node.as_str())
                .ok_or(Error::InvalidArgument(
                    "invalid or duplicate placement Pool",
                ))?;
            node.reserved += usage.get(pool.pool.as_str()).copied().unwrap_or(0);
        }
        // Place large reservations first. The stable ID order makes retries deterministic.
        self.units
            .sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));
        let mut changes = Vec::new();
        let mut backing_devices = BTreeMap::new();
        let mut growth_bytes = 0u64;
        for unit in self.units {
            let current = unit
                .current
                .as_ref()
                .map(|owner| pools[owner.pool.as_str()]);
            let draining = current.is_some_and(|pool| draining_stores.contains(pool.pool.as_str()));
            let store_drain = current.is_some_and(|pool| self.drain_stores.contains(&pool.pool));
            let growing = current.is_some() && !draining;
            let store_scoped = |target: &Target| {
                current.is_some()
                    && (store_drain
                        || explicit_joining.is_some_and(|joining| joining.contains(&target.pool)))
            };
            if growing
                && growth.is_none_or(|(limits, joining)| {
                    current.is_some_and(|pool| joining.contains(pool.pool.as_str()))
                        || unit.bytes > limits.max_move_bytes - growth_bytes
                })
            {
                continue;
            }
            let eligible = self
                .pools
                .iter()
                .filter(|pool| {
                    let scoped = store_scoped(pool);
                    !draining_stores.contains(pool.pool.as_str())
                        && current.is_none_or(|source| {
                            source.pool != pool.pool
                                && (!scoped || scope::allows_store_move(source, pool))
                        })
                        && pool.protocols.contains(&unit.id.kind)
                        && (unit.id.kind != StorageKind::BlockStripe
                            || ((!growing && !scoped)
                                || pool.block_shards.contains(&unit.id.shard))
                                && stripes
                                    .get(&unit.id.resource)
                                    .is_none_or(|reserved| reserved.allows(pool, current, scoped)))
                })
                .filter_map(|pool| {
                    let reserved = usage[pool.pool.as_str()].checked_add(unit.bytes)?;
                    (reserved <= pool.capacity_bytes).then_some((pool, reserved))
                });

            let choice = if let Some((_, joining)) = growth {
                let key = unit.id.rank_key(unit.lane);
                let rank = |pool: &Target| {
                    (
                        score(key, pool_ids[pool.pool.as_str()], pool.weight),
                        pool_ids[pool.pool.as_str()],
                    )
                };
                if let Some(current) = current.filter(|_| !draining) {
                    // Include the source even when it has no spare copy capacity.
                    let source = (current, usage[current.pool.as_str()]);
                    let Some(winner) = eligible
                        .chain(std::iter::once(source))
                        .max_by_key(|(pool, _)| rank(pool))
                    else {
                        continue;
                    };
                    if winner.0.pool == current.pool || !joining.contains(winner.0.pool.as_str()) {
                        continue;
                    }
                    Some(winner)
                } else {
                    eligible.max_by_key(|(pool, _)| rank(pool))
                }
            } else {
                eligible.min_by(|(a, a_used), (b, b_used)| {
                    let a_node = &nodes[a.node.as_str()];
                    let b_node = &nodes[b.node.as_str()];
                    fraction_cmp(
                        a_node.reserved + unit.bytes,
                        a_node.capacity,
                        b_node.reserved + unit.bytes,
                        b_node.capacity,
                    )
                    .then_with(|| {
                        fraction_cmp(*a_used, a.capacity_bytes, *b_used, b.capacity_bytes)
                    })
                    .then_with(|| a.pool.cmp(&b.pool))
                })
            };
            let (target, reserved) = choice.ok_or_else(|| {
                Error::ResourceExhausted(format!(
                    "no eligible Pool can reserve {} bytes for {:?}",
                    unit.bytes, unit.id
                ))
            })?;
            let epoch = unit
                .current
                .as_ref()
                .map(|owner| {
                    owner
                        .epoch
                        .checked_add(1)
                        .ok_or(Error::InvalidArgument("owner epoch cannot advance"))
                })
                .transpose()?
                .unwrap_or(1);
            if growing {
                growth_bytes += unit.bytes;
            }
            // Source and destination remain charged until durable cutover.
            let usage_slot = usage
                .get_mut(target.pool.as_str())
                .ok_or(Error::InvalidArgument(
                    "invalid or duplicate placement Pool",
                ))?;
            *usage_slot = reserved;
            let node_slot = nodes
                .get_mut(target.node.as_str())
                .ok_or(Error::InvalidArgument(
                    "invalid or duplicate placement Pool",
                ))?;
            node_slot.reserved += unit.bytes;
            if unit.id.kind == StorageKind::BlockStripe {
                stripes
                    .entry(unit.id.resource.clone())
                    .or_default()
                    .reserve(target);
            }
            let store_scoped = store_scoped(target);
            if store_scoped {
                for pool in current.into_iter().chain(std::iter::once(target)) {
                    backing_devices
                        .entry(pool.pool.clone())
                        .or_insert_with(|| pool.backing_devices.iter().cloned().collect());
                }
            }
            changes.push(Change {
                id: unit.id,
                bytes: unit.bytes,
                source: unit.current,
                target: Owner {
                    pool: target.pool.clone(),
                    epoch,
                },
                target_node: target.node.clone(),
                store_scoped,
            });
        }
        Ok(Plan {
            revision: self.revision,
            changes,
            backing_devices,
            growth: self.growth.is_some(),
        })
    }
}

fn fraction_cmp(a: u64, a_total: u64, b: u64, b_total: u64) -> std::cmp::Ordering {
    (u128::from(a) * u128::from(b_total)).cmp(&(u128::from(b) * u128::from(a_total)))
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
