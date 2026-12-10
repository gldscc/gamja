//! One-shot, restart-idempotent migration of legacy raw projection route pins into the
//! dedicated [`projection_route_key`] namespace.
//!
//! Before the projection route keyspace existed, projections pinned the raw `projection_id`
//! bytes in the shared key route map. Each shard migrates the raw pins it owns exactly once,
//! recording [`PROJECTION_ROUTE_MIGRATION_KEY`] in the same atomic batch as its final chunk;
//! brand-new shards are stamped together with their identity so post-upgrade raw pins of
//! other subsystems are never reinterpreted as projection pins.
//!
//! Classification of a raw pin `K -> S` whose bytes form a valid [`ProjectionId`]:
//! - widths outside the shared raw widths (`4` RDB, `8` Table, `16` Block) are projection-only:
//!   the raw pin is retired and `projection_route_key(K) -> S` is pinned (ownership and
//!   indeterminate reservations both preserved);
//! - shared widths preserve the raw pin and also reserve the projection namespace on `S`
//!   if unpinned. Both subsystems could reserve before writing metadata, so a live record
//!   in either catalog cannot exclude a reservation in the other.
#![forbid(unsafe_code)]

use super::{
    MAX_PINNED_ROUTES, ROUTE_COMMIT_WAIT, RouterTopology, decode_route_entry, encode_route_entry,
    key_route_kv_key, projection_route_key, read_persisted_shard_id,
};
use crate::microstore::MicroStoreShard;
use contracts::unified_view::ProjectionId;
use model::{Error, Result};
use volume::KvOp;

/// Per-shard marker recording that legacy raw projection pins on this shard were migrated.
pub const PROJECTION_ROUTE_MIGRATION_KEY: &[u8] = b"\x80pool/microstore/shard/v1/proj-route-ns";

/// Maximum route pins migrated per atomic `commit_kv_ops` batch.
const MIGRATION_CHUNK_PINS: usize = 256;

enum Action {
    /// Delete the raw pin and pin the projection namespace on the same shard if absent.
    Retire { pin_ns: bool },
    /// Keep the raw pin and pin the projection namespace on the same shard.
    Mirror,
}

struct Planned {
    raw: Vec<u8>,
    ns: Vec<u8>,
    action: Action,
}

/// Migrate every unmarked shard's legacy raw projection pins in `topology`.
///
/// Writable shards persist the migration durably (chunked, each chunk atomic and
/// re-runnable) and stamp [`PROJECTION_ROUTE_MIGRATION_KEY`]; Follower or fenced shards apply
/// the same plan in memory only so the next writable rebuild persists it.
pub(crate) fn migrate_legacy_projection_routes(topology: &mut RouterTopology) -> Result<()> {
    for shard in topology.shards.clone() {
        let snap = shard.store.snapshot()?;
        if snap
            .get_with(PROJECTION_ROUTE_MIGRATION_KEY, decode_route_entry)?
            .is_some()
        {
            continue;
        }
        let plan = plan_shard(topology, &shard);
        let added = plan
            .iter()
            .filter(|p| matches!(p.action, Action::Mirror | Action::Retire { pin_ns: true }))
            .count();
        let retired = plan
            .iter()
            .filter(|p| matches!(p.action, Action::Retire { .. }))
            .count();
        if topology.total_pins() - retired + added > MAX_PINNED_ROUTES {
            return Err(Error::ResourceExhausted(
                "microstore route table capacity exceeded during projection route migration".into(),
            ));
        }
        let writable = !shard.is_fenced() && !shard.owner.runtime().is_follower();
        if writable {
            persist_shard_plan(&shard, &plan)?;
        }
        for p in plan {
            match p.action {
                Action::Retire { pin_ns } => {
                    topology.key_routes.remove(&p.raw);
                    if pin_ns {
                        topology.key_routes.insert(p.ns, shard.shard_id);
                    }
                }
                Action::Mirror => {
                    topology.key_routes.insert(p.ns, shard.shard_id);
                }
            }
        }
    }
    Ok(())
}

fn plan_shard(topology: &RouterTopology, shard: &MicroStoreShard) -> Vec<Planned> {
    let mut raws: Vec<&Vec<u8>> = topology
        .key_routes
        .iter()
        .filter(|&(key, &sid)| sid == shard.shard_id && is_projection_id(key))
        .map(|(key, _)| key)
        .collect();
    raws.sort();
    let mut plan = Vec::with_capacity(raws.len());
    for raw in raws {
        let ns = projection_route_key(raw);
        let ns_free = !topology.key_routes.contains_key(&ns);
        let action = if !matches!(raw.len(), 4 | 8 | 16) {
            Action::Retire { pin_ns: ns_free }
        } else if ns_free {
            Action::Mirror
        } else {
            continue;
        };
        plan.push(Planned {
            raw: raw.clone(),
            ns,
            action,
        });
    }
    plan
}

fn persist_shard_plan(shard: &MicroStoreShard, plan: &[Planned]) -> Result<()> {
    if read_persisted_shard_id(&shard.store)? != Some(shard.shard_id) {
        return Err(Error::Conflict(
            format!(
                "micro-store shard {} must persist its shard identity before migrating routes",
                shard.shard_id
            )
            .into(),
        ));
    }
    let entry = encode_route_entry(shard.shard_id)?;
    let mut chunks = plan.chunks(MIGRATION_CHUNK_PINS).peekable();
    if chunks.peek().is_none() {
        return shard.store.commit_kv_ops(
            &[KvOp::Put(PROJECTION_ROUTE_MIGRATION_KEY, &entry)],
            ROUTE_COMMIT_WAIT,
        );
    }
    while let Some(chunk) = chunks.next() {
        let mut keys: Vec<(Vec<u8>, bool)> = Vec::with_capacity(chunk.len() * 2);
        for p in chunk {
            match p.action {
                Action::Retire { pin_ns } => {
                    keys.push((key_route_kv_key(&p.raw)?, false));
                    if pin_ns {
                        keys.push((key_route_kv_key(&p.ns)?, true));
                    }
                }
                Action::Mirror => keys.push((key_route_kv_key(&p.ns)?, true)),
            }
        }
        let mut ops: Vec<KvOp<'_>> = keys
            .iter()
            .map(|(k, put)| {
                if *put {
                    KvOp::Put(k.as_slice(), entry.as_slice())
                } else {
                    KvOp::Delete(k.as_slice())
                }
            })
            .collect();
        if chunks.peek().is_none() {
            ops.push(KvOp::Put(PROJECTION_ROUTE_MIGRATION_KEY, &entry));
        }
        shard.store.commit_kv_ops(&ops, ROUTE_COMMIT_WAIT)?;
    }
    Ok(())
}

fn is_projection_id(key: &[u8]) -> bool {
    std::str::from_utf8(key).is_ok_and(|s| ProjectionId::validate_str(s).is_ok())
}
