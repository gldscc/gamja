//! Deterministic pool-capacity and growth/drain placement planner.

use super::{
    Change, Growth, MAX_POOLS, MAX_UNITS, NodeCapacity, Owner, Plan, Request, StorageKind, Target,
    Unit, pool_id, scope, valid_id,
};
use crate::rank::{MAX_WEIGHT, score};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

struct ValidatedPools<'a> {
    usage: BTreeMap<&'a str, u64>,
    pool_ids: BTreeMap<&'a str, [u8; 16]>,
    nodes: BTreeMap<&'a str, NodeCapacity>,
    pools: BTreeMap<&'a str, &'a Target>,
}

struct PlanState<'a> {
    pools: &'a [Target],
    pool_map: &'a BTreeMap<&'a str, &'a Target>,
    pool_ids: &'a BTreeMap<&'a str, [u8; 16]>,
    drain_stores: &'a BTreeSet<String>,
    draining_stores: &'a BTreeSet<&'a str>,
    growth: Option<(&'a Growth, &'a BTreeSet<&'a str>)>,
    explicit_joining: Option<&'a BTreeSet<String>>,
    usage: BTreeMap<&'a str, u64>,
    nodes: BTreeMap<&'a str, NodeCapacity>,
    stripes: BTreeMap<String, scope::StripeReservations<'a>>,
    backing_devices: BTreeMap<String, BTreeSet<String>>,
    growth_bytes: u64,
}

impl<'a> PlanState<'a> {
    fn is_store_scoped(&self, current: Option<&Target>, target: &Target) -> bool {
        let store_drain = current.is_some_and(|pool| self.drain_stores.contains(&pool.pool));
        current.is_some()
            && (store_drain
                || self
                    .explicit_joining
                    .is_some_and(|joining| joining.contains(&target.pool)))
    }

    fn select_target(
        &self,
        unit: &Unit,
        current: Option<&'a Target>,
        draining: bool,
        growing: bool,
    ) -> Result<Option<(&'a Target, u64)>> {
        let eligible = self
            .pools
            .iter()
            .filter(|pool| {
                let scoped = self.is_store_scoped(current, pool);
                !self.draining_stores.contains(pool.pool.as_str())
                    && current.is_none_or(|source| {
                        source.pool != pool.pool
                            && (!scoped || scope::allows_store_move(source, pool))
                    })
                    && pool.protocols.contains(&unit.id.kind)
                    && (unit.id.kind != StorageKind::BlockStripe
                        || ((!growing && !scoped) || pool.block_shards.contains(&unit.id.shard))
                            && self
                                .stripes
                                .get(&unit.id.resource)
                                .is_none_or(|reserved| reserved.allows(pool, current, scoped)))
            })
            .filter_map(|pool| {
                let reserved = self.usage[pool.pool.as_str()].checked_add(unit.bytes)?;
                (reserved <= pool.capacity_bytes).then_some((pool, reserved))
            });

        if let Some((_, joining)) = self.growth {
            let key = unit.id.rank_key(unit.lane);
            let rank = |pool: &Target| {
                (
                    score(key, self.pool_ids[pool.pool.as_str()], pool.weight),
                    self.pool_ids[pool.pool.as_str()],
                )
            };
            if let Some(current) = current.filter(|_| !draining) {
                // Include the source even when it has no spare copy capacity.
                let source = (current, self.usage[current.pool.as_str()]);
                let Some(winner) = eligible
                    .chain(std::iter::once(source))
                    .max_by_key(|(pool, _)| rank(pool))
                else {
                    return Ok(None);
                };
                if winner.0.pool == current.pool || !joining.contains(winner.0.pool.as_str()) {
                    return Ok(None);
                }
                return Ok(Some(winner));
            }
            return eligible
                .max_by_key(|(pool, _)| rank(pool))
                .map(Some)
                .ok_or_else(|| {
                    Error::ResourceExhausted(
                        format!(
                            "no eligible Pool can reserve {} bytes for {:?}",
                            unit.bytes, unit.id
                        )
                        .into(),
                    )
                });
        }

        eligible
            .min_by(|(a, a_used), (b, b_used)| {
                let a_node = &self.nodes[a.node.as_str()];
                let b_node = &self.nodes[b.node.as_str()];
                fraction_cmp(
                    a_node.reserved + unit.bytes,
                    a_node.capacity,
                    b_node.reserved + unit.bytes,
                    b_node.capacity,
                )
                .then_with(|| fraction_cmp(*a_used, a.capacity_bytes, *b_used, b.capacity_bytes))
                .then_with(|| a.pool.cmp(&b.pool))
            })
            .map(Some)
            .ok_or_else(|| {
                Error::ResourceExhausted(
                    format!(
                        "no eligible Pool can reserve {} bytes for {:?}",
                        unit.bytes, unit.id
                    )
                    .into(),
                )
            })
    }

    fn apply_unit(&mut self, unit: Unit) -> Result<Option<Change>> {
        let current = unit
            .current
            .as_ref()
            .map(|owner| self.pool_map[owner.pool.as_str()]);
        let draining =
            current.is_some_and(|pool| self.draining_stores.contains(pool.pool.as_str()));
        let growing = current.is_some() && !draining;
        if growing
            && self.growth.is_none_or(|(limits, joining)| {
                current.is_some_and(|pool| joining.contains(pool.pool.as_str()))
                    || unit.bytes > limits.max_move_bytes - self.growth_bytes
            })
        {
            return Ok(None);
        }

        let Some((target, reserved)) = self.select_target(&unit, current, draining, growing)?
        else {
            return Ok(None);
        };
        let epoch = unit
            .current
            .as_ref()
            .map(|owner| {
                owner
                    .epoch
                    .checked_add(1)
                    .ok_or(Error::InvalidArgument("owner epoch cannot advance".into()))
            })
            .transpose()?
            .unwrap_or(1);
        if growing {
            self.growth_bytes += unit.bytes;
        }
        // Source and destination remain charged until durable cutover.
        let usage_slot = self
            .usage
            .get_mut(target.pool.as_str())
            .ok_or(Error::InvalidArgument(
                "invalid or duplicate placement Pool".into(),
            ))?;
        *usage_slot = reserved;
        let node_slot = self
            .nodes
            .get_mut(target.node.as_str())
            .ok_or(Error::InvalidArgument(
                "invalid or duplicate placement Pool".into(),
            ))?;
        node_slot.reserved += unit.bytes;
        if unit.id.kind == StorageKind::BlockStripe {
            self.stripes
                .entry(unit.id.resource.clone())
                .or_default()
                .reserve(target);
        }
        let store_scoped = self.is_store_scoped(current, target);
        if store_scoped {
            for pool in current.into_iter().chain(std::iter::once(target)) {
                self.backing_devices
                    .entry(pool.pool.clone())
                    .or_insert_with(|| pool.backing_devices.iter().cloned().collect());
            }
        }
        Ok(Some(Change {
            id: unit.id,
            bytes: unit.bytes,
            source: unit.current,
            target: Owner {
                pool: target.pool.clone(),
                epoch,
            },
            target_node: target.node.clone(),
            store_scoped,
        }))
    }
}

impl Request {
    fn validate_pools(&self) -> Result<ValidatedPools<'_>> {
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
                    "invalid or duplicate placement Pool".into(),
                ));
            }
            let node = nodes.entry(target.node.as_str()).or_default();
            node.capacity =
                node.capacity
                    .checked_add(target.capacity_bytes)
                    .ok_or(Error::InvalidArgument(
                        "node capacity exceeds 64-bit bytes".into(),
                    ))?;
        }
        let pools: BTreeMap<_, _> = self.pools.iter().map(|p| (p.pool.as_str(), p)).collect();
        Ok(ValidatedPools {
            usage,
            pool_ids,
            nodes,
            pools,
        })
    }

    fn resolve_joining_stores<'a>(
        &'a self,
        pools: &BTreeMap<&'a str, &'a Target>,
        nodes: &BTreeMap<&'a str, NodeCapacity>,
        draining_stores: &BTreeSet<&'a str>,
    ) -> Result<Option<BTreeSet<&'a str>>> {
        self.growth
            .as_ref()
            .map(|growth| {
                let stores =
                    scope::stores(pools, nodes, &growth.joining_nodes, &growth.joining_stores)?;
                if stores.is_empty()
                    || growth.max_move_bytes == 0
                    || !stores.is_disjoint(draining_stores)
                {
                    return Err(Error::InvalidArgument(
                        "invalid growth membership or move budget".into(),
                    ));
                }
                Ok(stores)
            })
            .transpose()
    }

    fn validate_and_reserve_units<'a>(
        &'a self,
        req: ReserveUnitsReq<'a, '_>,
    ) -> Result<BTreeMap<String, scope::StripeReservations<'a>>> {
        let mut seen = BTreeSet::new();
        let mut lanes = BTreeSet::new();
        let mut stripes = BTreeMap::<String, scope::StripeReservations<'a>>::new();
        for unit in req.units {
            if !valid_id(&unit.id.resource) || unit.bytes == 0 || !seen.insert(&unit.id) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement unit".into(),
                ));
            }
            if self.growth.is_some()
                && unit.id.kind == StorageKind::BlockStripe
                && (unit.lane.is_none() || pool_id(&unit.id.resource).is_err())
            {
                return Err(Error::InvalidArgument(
                    "Block growth needs a valid volume ID and stripe lane".into(),
                ));
            }
            if let Some(lane) = unit.lane
                && (unit.id.kind != StorageKind::BlockStripe
                    || lane > 1
                    || !lanes.insert((&unit.id.resource, lane)))
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate CSI stripe lane".into(),
                ));
            }
            if let Some(current) = &unit.current {
                let target = req
                    .pools
                    .get(current.pool.as_str())
                    .filter(|pool| pool.protocols.contains(&unit.id.kind))
                    .ok_or(Error::InvalidArgument(
                        "current owner is absent or incompatible".into(),
                    ))?;
                if unit.id.kind == StorageKind::BlockStripe {
                    stripes
                        .entry(unit.id.resource.clone())
                        .or_default()
                        .reserve(target);
                }
                if current.epoch == 0 {
                    return Err(Error::InvalidArgument("owner epoch must be nonzero".into()));
                }
                let reserved =
                    req.usage
                        .get_mut(target.pool.as_str())
                        .ok_or(Error::InvalidArgument(
                            "current owner is absent or incompatible".into(),
                        ))?;
                *reserved = reserved
                    .checked_add(unit.bytes)
                    .filter(|used| *used <= target.capacity_bytes)
                    .ok_or_else(|| {
                        Error::ResourceExhausted("current Pool reservations exceed capacity".into())
                    })?;
            }
        }
        for pool in &self.pools {
            // Every Pool's reservation is bounded by its share of this capacity.
            let node = req
                .nodes
                .get_mut(pool.node.as_str())
                .ok_or(Error::InvalidArgument(
                    "invalid or duplicate placement Pool".into(),
                ))?;
            node.reserved += req.usage.get(pool.pool.as_str()).copied().unwrap_or(0);
        }
        Ok(stripes)
    }

    pub(super) fn plan(mut self) -> Result<Plan> {
        if self.revision == 0
            || self.pools.is_empty()
            || self.pools.len() > MAX_POOLS
            || self.units.len() > MAX_UNITS
        {
            return Err(Error::InvalidArgument(
                "invalid placement inventory bounds or revision".into(),
            ));
        }

        let mut units = std::mem::take(&mut self.units);
        let ValidatedPools {
            mut usage,
            pool_ids,
            mut nodes,
            pools,
        } = self.validate_pools()?;
        let draining_stores = scope::stores(&pools, &nodes, &self.drain_nodes, &self.drain_stores)?;
        let joining_stores = self.resolve_joining_stores(&pools, &nodes, &draining_stores)?;
        let stripes = self.validate_and_reserve_units(ReserveUnitsReq {
            units: &units,
            pools: &pools,
            usage: &mut usage,
            nodes: &mut nodes,
        })?;

        // Place large reservations first. The stable ID order makes retries deterministic.
        units.sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));

        let mut state = PlanState {
            pools: &self.pools,
            pool_map: &pools,
            pool_ids: &pool_ids,
            drain_stores: &self.drain_stores,
            draining_stores: &draining_stores,
            growth: self.growth.as_ref().zip(joining_stores.as_ref()),
            explicit_joining: self.growth.as_ref().map(|growth| &growth.joining_stores),
            usage,
            nodes,
            stripes,
            backing_devices: BTreeMap::new(),
            growth_bytes: 0,
        };
        let mut changes = Vec::new();
        for unit in units {
            if let Some(change) = state.apply_unit(unit)? {
                changes.push(change);
            }
        }
        Ok(Plan {
            revision: self.revision,
            changes,
            backing_devices: state.backing_devices,
            growth: self.growth.is_some(),
        })
    }
}

struct ReserveUnitsReq<'a, 'b> {
    units: &'b [Unit],
    pools: &'b BTreeMap<&'a str, &'a Target>,
    usage: &'b mut BTreeMap<&'a str, u64>,
    nodes: &'b mut BTreeMap<&'a str, NodeCapacity>,
}

fn fraction_cmp(a: u64, a_total: u64, b: u64, b_total: u64) -> std::cmp::Ordering {
    (u128::from(a) * u128::from(b_total)).cmp(&(u128::from(b) * u128::from(a_total)))
}
