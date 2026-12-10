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
//! - shared widths with live foreign data on `S` keep the genuine foreign raw pin and pin the
//!   projection namespace on `S` only if projection metadata lives there;
//! - shared widths with projection metadata on `S` and no foreign data are projection-only and
//!   migrate like the first case;
//! - shared widths with neither are indeterminate reservations of an unknown owner: the raw
//!   pin is kept and mirrored into the projection namespace on `S`.
#![forbid(unsafe_code)]

use super::{
    MAX_PINNED_ROUTES, ROUTE_COMMIT_WAIT, RouterTopology, backfill::RDB_PREFIXES,
    decode_route_entry, encode_route_entry, key_route_kv_key, projection_route_key,
    read_persisted_shard_id,
};
use crate::microstore::MicroStoreShard;
use contracts::{block::VolumeId, storage::TABLE_KEY_PREFIX, unified_view::ProjectionId};
use model::{Error, Result};
use volume::{KvOp, Snapshot};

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
        let plan = plan_shard(topology, &shard, &snap)?;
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

fn plan_shard(
    topology: &RouterTopology,
    shard: &MicroStoreShard,
    snap: &Snapshot,
) -> Result<Vec<Planned>> {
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
        } else {
            let proj_here = snap.get(&projection_meta_key(raw))?.is_some();
            match (has_foreign_data(shard, snap, raw)?, proj_here) {
                (true, true) if ns_free => Action::Mirror,
                (true, _) => continue,
                (false, true) => Action::Retire { pin_ns: ns_free },
                (false, false) if ns_free => Action::Mirror,
                (false, false) => continue,
            }
        };
        plan.push(Planned {
            raw: raw.clone(),
            ns,
            action,
        });
    }
    Ok(plan)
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

fn projection_meta_key(raw: &[u8]) -> Vec<u8> {
    let prefix = crate::projection::keys::PROJ_PREFIX;
    let mut key = Vec::with_capacity(prefix.len() + raw.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(raw);
    key
}

/// `true` if `shard` holds live RDB (`4`), Table (`8`), or Block (`16`) data for raw key `raw`.
fn has_foreign_data(shard: &MicroStoreShard, snap: &Snapshot, raw: &[u8]) -> Result<bool> {
    match raw.len() {
        4 => {
            for prefix in RDB_PREFIXES {
                if prefix_has_entry(snap, prefix, raw)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        8 => prefix_has_entry(snap, TABLE_KEY_PREFIX, raw),
        16 => {
            let mut id = [0u8; 16];
            id.copy_from_slice(raw);
            shard.has_live_block_volume(VolumeId(id))
        }
        _ => Ok(false),
    }
}

fn prefix_has_entry(snap: &Snapshot, prefix: &[u8], raw: &[u8]) -> Result<bool> {
    let mut full = Vec::with_capacity(prefix.len() + raw.len());
    full.extend_from_slice(prefix);
    full.extend_from_slice(raw);
    if !snap.may_contain_prefix(&full) {
        return Ok(false);
    }
    Ok(!snap.scan_prefix(&full, None, 1)?.entries.is_empty())
}
