//! Shared Pool capacity and placement. Callers publish only after the shard has moved.
mod publication;
mod rank;
use model::{ChunkId, Error, Result};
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
    growth: Option<Growth>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Growth {
    joining_nodes: BTreeSet<String>,
    max_move_bytes: u64,
}

const fn unit_weight() -> u8 {
    1
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub revision: u64,
    pub changes: Vec<Change>,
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

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn pool_id(id: &str) -> Result<[u8; 16]> {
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
            || self.drain_nodes.len() > MAX_POOLS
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
            if !valid_id(&target.node)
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
        if !self
            .drain_nodes
            .iter()
            .all(|node| nodes.contains_key(node.as_str()))
        {
            return Err(Error::InvalidArgument(
                "drain node is absent from the inventory",
            ));
        }

        if let Some(growth) = &self.growth
            && (growth.joining_nodes.is_empty()
                || growth.max_move_bytes == 0
                || growth.joining_nodes.iter().any(|node| {
                    !nodes.contains_key(node.as_str()) || self.drain_nodes.contains(node)
                }))
        {
            return Err(Error::InvalidArgument(
                "invalid growth nodes or move budget",
            ));
        }

        let mut seen = BTreeSet::new();
        let mut lanes = BTreeSet::new();
        let mut block_nodes = BTreeMap::<String, BTreeSet<String>>::new();
        let pools: BTreeMap<_, _> = self.pools.iter().map(|p| (p.pool.as_str(), p)).collect();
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
                    block_nodes
                        .entry(unit.id.resource.clone())
                        .or_default()
                        .insert(target.node.clone());
                }
                if current.epoch == 0 {
                    return Err(Error::InvalidArgument("owner epoch must be nonzero"));
                }
                let reserved = usage.get_mut(target.pool.as_str()).expect("validated Pool");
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
            nodes
                .get_mut(pool.node.as_str())
                .expect("validated node")
                .reserved += usage[pool.pool.as_str()];
        }
        // Place large reservations first. The stable ID order makes retries deterministic.
        self.units
            .sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));
        let mut changes = Vec::new();
        let mut growth_bytes = 0u64;
        for unit in self.units {
            let current = unit
                .current
                .as_ref()
                .map(|owner| pools[owner.pool.as_str()]);
            let draining = current.is_some_and(|pool| self.drain_nodes.contains(&pool.node));
            let growing = current.is_some() && !draining;
            let growth = self.growth.as_ref();
            if growing
                && growth.is_none_or(|limits| {
                    current.is_some_and(|pool| limits.joining_nodes.contains(&pool.node))
                        || unit.bytes > limits.max_move_bytes - growth_bytes
                })
            {
                continue;
            }
            let eligible = self
                .pools
                .iter()
                .filter(|pool| {
                    !self.drain_nodes.contains(&pool.node)
                        && pool.protocols.contains(&unit.id.kind)
                        && (unit.id.kind != StorageKind::BlockStripe
                            || !growing
                            || pool.block_shards.contains(&unit.id.shard))
                        && (unit.id.kind != StorageKind::BlockStripe
                            || !block_nodes
                                .get(&unit.id.resource)
                                .is_some_and(|nodes| nodes.contains(&pool.node)))
                })
                .filter_map(|pool| {
                    let reserved = usage[pool.pool.as_str()].checked_add(unit.bytes)?;
                    (reserved <= pool.capacity_bytes).then_some((pool, reserved))
                });

            let choice = if growth.is_some() {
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
                    let winner = eligible
                        .chain(std::iter::once(source))
                        .max_by_key(|(pool, _)| rank(pool))
                        .expect("source always participates in growth ranking");
                    if winner.0.pool == current.pool
                        || !growth.unwrap().joining_nodes.contains(&winner.0.node)
                    {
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
            *usage.get_mut(target.pool.as_str()).expect("validated Pool") = reserved;
            nodes
                .get_mut(target.node.as_str())
                .expect("validated node")
                .reserved += unit.bytes;
            if unit.id.kind == StorageKind::BlockStripe {
                block_nodes
                    .entry(unit.id.resource.clone())
                    .or_default()
                    .insert(target.node.clone());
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
            });
        }
        Ok(Plan {
            revision: self.revision,
            changes,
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
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn joining_pool_only_takes_higher_ranked_shards_within_budget() -> Result<()> {
        let a = format!("{:032x}", 1);
        let b = format!("{:032x}", 2);
        let c = format!("{:032x}", 3);
        let mut expected = BTreeSet::new();
        let units = (0..96)
            .map(|i| {
                let (kind, resource, shard, lane) = match i % 3 {
                    0 => (StorageKind::ObjectRange, format!("bucket-{i}"), 0, None),
                    1 => (StorageKind::Filesystem, i.to_string(), 0, None),
                    _ => (
                        StorageKind::BlockStripe,
                        format!("{:032x}", i + 1),
                        7,
                        Some(0),
                    ),
                };
                let id = UnitId {
                    kind,
                    resource,
                    shard,
                };
                let key = id.rank_key(lane);
                let ranked = |pool: &str| {
                    (
                        score(key, pool_id(pool).unwrap(), 1),
                        pool_id(pool).unwrap(),
                    )
                };
                let current = if ranked(&a) > ranked(&b) { &a } else { &b };
                if ranked(&c) > ranked(current) {
                    expected.insert(id.clone());
                }
                json!({"id":id,"bytes":4096,"current":{"pool":current,"epoch":4},"lane":lane})
            })
            .collect::<Vec<_>>();
        let pool = |id: &str, node: &str| {
            json!({
                "pool":id,"node":node,"capacity_bytes":1048576,"unavailable_bytes":0,
                "protocols":["s3","nfs","block"],"block_shards":[7],
            })
        };
        let mut inventory = json!({
            "revision":4, "pools":[pool(&a,"a"),pool(&b,"b"),pool(&c,"c")], "units":units,
            "growth":{"joining_nodes":["c"],"max_move_bytes":1048576},
        });
        let plan = plan_bytes(&serde_json::to_vec(&inventory).unwrap())?;
        assert!(expected.len() > 4 && expected.len() < 96);
        assert_eq!(
            plan.changes
                .iter()
                .map(|change| change.id.clone())
                .collect::<BTreeSet<_>>(),
            expected
        );
        assert!(
            plan.changes
                .iter()
                .all(|change| change.target.pool == c && change.target.epoch == 5)
        );
        inventory["growth"]["max_move_bytes"] = json!(4096 * 2);
        let limited = plan_bytes(&serde_json::to_vec(&inventory).unwrap())?;
        assert_eq!(limited.changes.len(), 2);
        inventory["pools"].as_array_mut().unwrap().reverse();
        inventory["units"].as_array_mut().unwrap().reverse();
        assert_eq!(
            serde_json::to_value(limited).unwrap(),
            serde_json::to_value(plan_bytes(&serde_json::to_vec(&inventory).unwrap())?).unwrap(),
        );
        Ok(())
    }
}
