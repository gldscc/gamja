//! Capacity planning for owner placement. Only protocol-specific authorities publish routes.
use model::{Error, Result};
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
#[serde(rename_all = "snake_case")]
pub(crate) enum Protocol {
    S3,
    Nfs,
    Block,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnitId {
    pub(crate) protocol: Protocol,
    pub(crate) resource: String,
    pub(crate) shard: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    pub(crate) pool: String,
    pub(crate) epoch: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    id: UnitId,
    bytes: u64,
    current: Option<Owner>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pool: String,
    node: String,
    capacity_bytes: u64,
    unavailable_bytes: u64,
    protocols: Vec<Protocol>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    revision: u64,
    pools: Vec<Target>,
    units: Vec<Unit>,
    #[serde(default)]
    drain_nodes: BTreeSet<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Plan {
    pub(crate) revision: u64,
    pub(crate) changes: Vec<Change>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Change {
    pub(crate) id: UnitId,
    pub(crate) bytes: u64,
    pub(crate) source: Option<Owner>,
    pub(crate) target: Owner,
    target_node: String,
}

#[derive(Default)]
struct NodeCapacity {
    capacity: u64,
    reserved: u64,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_pool(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && id.bytes().any(|b| b != b'0')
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
        let mut nodes = BTreeMap::<&str, NodeCapacity>::new();
        for target in &self.pools {
            if !valid_pool(&target.pool)
                || !valid_id(&target.node)
                || target.capacity_bytes == 0
                || target.unavailable_bytes > target.capacity_bytes
                || target.protocols.is_empty()
                || target.protocols.len() > 3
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

        let mut seen = BTreeSet::new();
        let pools: BTreeMap<_, _> = self.pools.iter().map(|p| (p.pool.as_str(), p)).collect();
        for unit in &self.units {
            if !valid_id(&unit.id.resource) || unit.bytes == 0 || !seen.insert(&unit.id) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement unit",
                ));
            }
            if let Some(current) = &unit.current {
                let target = pools
                    .get(current.pool.as_str())
                    .filter(|pool| pool.protocols.contains(&unit.id.protocol))
                    .ok_or(Error::InvalidArgument(
                        "current owner is absent or incompatible",
                    ))?;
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
        drop(seen);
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
        for unit in self.units {
            let epoch = if let Some(current) = &unit.current {
                if !self
                    .drain_nodes
                    .contains(&pools[current.pool.as_str()].node)
                {
                    continue;
                }
                current
                    .epoch
                    .checked_add(1)
                    .ok_or(Error::InvalidArgument("owner epoch cannot advance"))?
            } else {
                1
            };
            let (target, reserved) = self
                .pools
                .iter()
                .filter(|pool| {
                    !self.drain_nodes.contains(&pool.node)
                        && pool.protocols.contains(&unit.id.protocol)
                })
                .filter_map(|pool| {
                    let reserved = usage[pool.pool.as_str()].checked_add(unit.bytes)?;
                    (reserved <= pool.capacity_bytes).then_some((pool, reserved))
                })
                .min_by(|(a, a_used), (b, b_used)| {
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
                .ok_or_else(|| {
                    Error::ResourceExhausted(format!(
                        "no eligible Pool can reserve {} bytes for {:?}",
                        unit.bytes, unit.id
                    ))
                })?;
            // Source remains fully reserved until a protocol authority commits the cutover.
            *usage.get_mut(target.pool.as_str()).expect("validated Pool") = reserved;
            nodes
                .get_mut(target.node.as_str())
                .expect("validated node")
                .reserved += unit.bytes;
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
        })
    }
}

fn fraction_cmp(a: u64, a_total: u64, b: u64, b_total: u64) -> std::cmp::Ordering {
    (u128::from(a) * u128::from(b_total)).cmp(&(u128::from(b) * u128::from(a_total)))
}

pub(crate) fn plan_file(path: &Path) -> Result<Plan> {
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

pub(crate) fn plan_bytes(bytes: &[u8]) -> Result<Plan> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(Error::InvalidArgument("placement inventory exceeds 1 MiB"));
    }
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid placement inventory JSON"))?;
    request.plan()
}

pub(super) fn plan(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_file(path)?).map_err(|error| Error::Backend(Box::new(error)))
}
