//! Shared Pool capacity and placement. Callers publish only after the shard has moved.
mod publication;
mod rank;
pub mod replication;
mod scope;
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
                    let winner = eligible
                        .chain(std::iter::once(source))
                        .max_by_key(|(pool, _)| rank(pool))
                        .expect("source always participates in growth ranking");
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
            *usage.get_mut(target.pool.as_str()).expect("validated Pool") = reserved;
            nodes
                .get_mut(target.node.as_str())
                .expect("validated node")
                .reserved += unit.bytes;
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
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture_store(
        id: u8,
        node: &str,
        device: &str,
        unavailable_bytes: u64,
    ) -> serde_json::Value {
        json!({
            "pool":format!("{id:032x}"),
            "node":node,
            "backing_devices":[device],
            "capacity_bytes":1048576,
            "unavailable_bytes":unavailable_bytes,
            "protocols":["s3","nfs","block"],
            "block_shards":[7,8]
        })
    }

    #[test]
    fn same_node_store_growth_uses_the_resolved_union() -> Result<()> {
        let source = format!("{:032x}", 1);
        let added = format!("{:032x}", 2);
        let completed = format!("{:032x}", 3);
        let resource = (0..96)
            .map(|i| UnitId {
                kind: StorageKind::ObjectRange,
                resource: format!("bucket-{i}"),
                shard: 0,
            })
            .find(|unit| {
                let key = unit.rank_key(None);
                [source.as_str(), completed.as_str()]
                    .into_iter()
                    .all(|owner| {
                        score(key, pool_id(owner).unwrap(), 1)
                            < score(key, pool_id(&added).unwrap(), 1)
                    })
            })
            .unwrap();
        let mut group = fixture_store(1, "node-a", "ssd-a1", 0);
        group["backing_devices"] = json!(["ssd-a1", "ssd-a0"]);
        let mut inventory = json!({
            "revision":1,
            "pools":[group, fixture_store(2,"node-a","ssd-a2",0), fixture_store(3,"node-b","ssd-b",0)],
            "units":[{"id":resource,"bytes":4096,"current":{"pool":source,"epoch":1}}],
            "growth":{"joining_nodes":["node-b"],"joining_stores":[added,completed],"max_move_bytes":4096}
        });
        let plan =
            |inventory: &serde_json::Value| plan_bytes(&serde_json::to_vec(inventory).unwrap());
        let changes = plan(&inventory)?.changes;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].target.pool, added);
        assert_eq!(changes[0].target.epoch, 2);
        assert!(changes[0].store_scoped);

        inventory["drain_nodes"] = json!(["node-a"]);
        assert!(matches!(plan(&inventory), Err(Error::InvalidArgument(_))));
        inventory["drain_nodes"] = json!([]);
        inventory["growth"]["joining_stores"] = json!([format!("{:032x}", 9)]);
        assert!(matches!(plan(&inventory), Err(Error::InvalidArgument(_))));
        Ok(())
    }

    #[test]
    fn draining_one_store_preserves_sibling_stripe_reservations() -> Result<()> {
        let source = format!("{:032x}", 1);
        let sibling = format!("{:032x}", 2);
        let destination = format!("{:032x}", 3);
        let volume = format!("{:032x}", 15);
        let mut incompatible = fixture_store(5, "node-d", "ssd-d", 0);
        incompatible["block_shards"] = json!([8]);
        let mut inventory = json!({
            "revision":2,
            "pools":[fixture_store(1,"node-a","ssd-a1",0),fixture_store(2,"node-b","ssd-b",0),
                     fixture_store(3,"node-a","ssd-a2",524288),fixture_store(4,"node-c","ssd-b",0),
                     incompatible],
            "units":[
                {"id":{"protocol":"block","resource":volume,"shard":7},"lane":0,
                 "bytes":4096,"current":{"pool":source,"epoch":5}},
                {"id":{"protocol":"block","resource":volume,"shard":8},"lane":1,
                 "bytes":4096,"current":{"pool":sibling,"epoch":6}}
            ],
            "drain_stores":[source]
        });
        let plan =
            |inventory: &serde_json::Value| plan_bytes(&serde_json::to_vec(inventory).unwrap());
        let changes = plan(&inventory)?.changes;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].id.shard, 7);
        assert_eq!(changes[0].target.pool, destination);
        assert_eq!(changes[0].target.epoch, 6);
        assert!(changes[0].store_scoped);

        inventory["pools"][2]["backing_devices"] = json!([]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][2]["backing_devices"] = json!(["ssd-a1"]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][2]["backing_devices"] = json!(["ssd-a2"]);
        inventory["pools"][1]["backing_devices"] = json!(["ssd-b", "ssd-a2"]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][1]["backing_devices"] = json!(["ssd-b", "ssd-b2"]);

        // Even an inventory with both original owners on one node must retain
        // the sibling's reservation when it excludes the moving lane's source.
        inventory["pools"][1]["node"] = json!("node-a");
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        Ok(())
    }

    #[test]
    fn same_node_files_drain_requires_two_distinct_declared_devices() -> Result<()> {
        let source = format!("{:032x}", 1);
        let target = format!("{:032x}", 2);
        let mut inventory = json!({
            "revision":3,
            "pools":[fixture_store(1,"node-a","ssd-a1",0),fixture_store(2,"node-a","ssd-a2",0)],
            "units":[{"id":{"protocol":"nfs","resource":"7","shard":0},
                      "bytes":4096,"current":{"pool":source,"epoch":4}}],
            "drain_stores":[source]
        });
        let plan =
            |inventory: &serde_json::Value| plan_bytes(&serde_json::to_vec(inventory).unwrap());
        assert_eq!(plan(&inventory)?.changes[0].target.pool, target);

        inventory["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a2"]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][1]["backing_devices"] = json!(["ssd-a3"]);
        assert_eq!(plan(&inventory)?.changes[0].target.pool, target);
        inventory["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a1"]);
        assert!(matches!(plan(&inventory), Err(Error::InvalidArgument(_))));
        inventory["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a2"]);

        inventory["pools"][1]["backing_devices"] = json!(["ssd-a1"]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][1]["backing_devices"] = json!([]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][0]["backing_devices"] = json!([]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        inventory["pools"][1]["node"] = json!("node-b");
        inventory["pools"][1]["backing_devices"] = json!(["ssd-a3"]);
        assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
        Ok(())
    }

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
