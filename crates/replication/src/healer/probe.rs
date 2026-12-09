//! Shard health probing and cluster node counting for `SlabFabric` self-healing.

use crate::slab::{SlabFabric, StripeRecord};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{ChunkId, Error, crypto::ct_eq, exec::global_fanout_pool};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

pub(super) struct SlabProbe {
    pub(super) present: Vec<bool>,
    pub(super) corrupt_online: Vec<u8>,
    pub(super) missing_or_unreachable: Vec<u8>,
    pub(super) not_found_online: BTreeSet<u8>,
}

pub(super) fn probe_slab(
    fabric: &SlabFabric,
    slab_id: SlabId,
    stripes: &[Arc<StripeRecord>],
    target_by_replica: &BTreeMap<ReplicaId, &ReplicaTarget>,
    verify_checksums: bool,
) -> SlabProbe {
    let Some(first) = stripes.first() else {
        return SlabProbe {
            present: Vec::new(),
            corrupt_online: Vec::new(),
            missing_or_unreachable: Vec::new(),
            not_found_online: BTreeSet::new(),
        };
    };
    let loc = Arc::clone(&first.location);
    let total = loc.shards.len();
    let transport = Arc::clone(fabric.transport());

    let mut candidate_indices = Vec::new();
    let mut present = vec![false; total];
    let mut corrupt_online = Vec::new();
    let mut missing_or_unreachable = Vec::new();
    let mut not_found_online = BTreeSet::new();

    for idx in 0..total {
        let rep = ReplicaId(loc.shards[idx].replica);
        let unhealthy =
            target_by_replica.get(&rep).is_some_and(|t| t.unhealthy) || !transport.is_healthy(rep);
        if unhealthy {
            missing_or_unreachable.push(idx as u8);
            continue;
        }
        let all_offsets = stripes
            .iter()
            .all(|s| s.shard_disk_offsets.get(idx).copied().flatten().is_some());
        if !all_offsets {
            not_found_online.insert(idx as u8);
            missing_or_unreachable.push(idx as u8);
            continue;
        }
        candidate_indices.push((idx, rep));
    }

    let stripes_arc: Vec<Arc<StripeRecord>> = stripes.to_vec();
    let jobs: Vec<_> = candidate_indices
        .into_iter()
        .map(|(idx, rep)| (idx, rep, Arc::clone(&transport), stripes_arc.clone()))
        .collect();

    let outcomes = global_fanout_pool()
        .map(jobs, move |(idx, rep, transport, stripes)| {
            if !verify_checksums {
                return match transport.describe_slab(rep, slab_id) {
                    Ok(Some(payload)) => {
                        let stripe_offsets: HashSet<_> = payload
                            .stripes
                            .iter()
                            .filter(|s| usize::from(s.shard_index) == idx)
                            .map(|s| (s.frame.header.logical_offset, s.disk_offset))
                            .collect();
                        let ok = stripes.iter().all(|s| {
                            s.shard_disk_offsets[idx].is_some_and(|disk_offset| {
                                stripe_offsets.contains(&(s.header.logical_offset, disk_offset))
                            })
                        });
                        if ok {
                            ProbeStatus::Healthy
                        } else {
                            ProbeStatus::NotFoundOnline
                        }
                    }
                    Ok(None) => ProbeStatus::NotFoundOnline,
                    Err(_) => ProbeStatus::Unreachable,
                };
            }

            for s in &stripes {
                let Some(off) = s.shard_disk_offsets[idx] else {
                    return ProbeStatus::NotFoundOnline;
                };
                let len = s.header.shard_bytes as usize;
                match transport.read_range(rep, slab_id, idx as u8, off, len) {
                    Ok(buf) => {
                        if buf.len() != len
                            || !ct_eq(&ChunkId::from_bytes(&buf).0, &s.shard_digests[idx].0)
                        {
                            return ProbeStatus::CorruptOnline;
                        }
                    }
                    Err(Error::NotFound) => return ProbeStatus::NotFoundOnline,
                    Err(Error::Corruption(_)) => return ProbeStatus::CorruptOnline,
                    Err(_) => return ProbeStatus::Unreachable,
                }
            }
            ProbeStatus::Healthy
        })
        .unwrap_or_default();

    for (pos, status) in outcomes.into_iter().enumerate() {
        let idx = loc
            .shards
            .iter()
            .filter(|sh| {
                let rep = ReplicaId(sh.replica);
                let unhealthy = target_by_replica.get(&rep).is_some_and(|t| t.unhealthy)
                    || !transport.is_healthy(rep);
                let all_off = stripes.iter().all(|s| {
                    s.shard_disk_offsets
                        .get(usize::from(sh.index))
                        .copied()
                        .flatten()
                        .is_some()
                });
                !unhealthy && all_off
            })
            .nth(pos)
            .map_or(pos, |s| usize::from(s.index));
        match status {
            ProbeStatus::Healthy => present[idx] = true,
            ProbeStatus::CorruptOnline => corrupt_online.push(idx as u8),
            ProbeStatus::NotFoundOnline => {
                not_found_online.insert(idx as u8);
                missing_or_unreachable.push(idx as u8);
            }
            ProbeStatus::Unreachable => missing_or_unreachable.push(idx as u8),
        }
    }

    corrupt_online.sort_unstable();
    missing_or_unreachable.sort_unstable();
    SlabProbe {
        present,
        corrupt_online,
        missing_or_unreachable,
        not_found_online,
    }
}

#[derive(Clone, Copy)]
enum ProbeStatus {
    Healthy,
    CorruptOnline,
    NotFoundOnline,
    Unreachable,
}

pub(super) fn count_cluster_nodes(targets: &[ReplicaTarget]) -> (usize, usize) {
    let mut nodes = BTreeMap::<&str, bool>::new();
    for target in targets {
        let entry = nodes.entry(target.node.as_str()).or_insert(false);
        if target.unhealthy {
            *entry = true;
        }
    }
    let total = nodes.len();
    let unhealthy = nodes.values().filter(|&&bad| bad).count();
    (unhealthy, total)
}
