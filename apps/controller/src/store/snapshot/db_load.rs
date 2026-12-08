use super::{
    CatalogSnapshot, ControllerReadSnapshot, EphemeralDeltaRing, OpsSnapshot, PartitionDirectory,
    SecuritySnapshot, TableCatalog, TopologySnapshot, default_cluster_feature_gate,
};
use crate::{
    ca::JoinTokenRecord,
    store::{
        AGENTS_TABLE, CA_ROOT_KEY, CA_STATE_TABLE, EXTERNAL_AUTH_CODEC, FEATURE_GATE_CODEC,
        HOOK_CONFIGS_TABLE, HOOK_DLQ_TABLE, ILM_POLICIES_TABLE, ISSUED_CERTS_TABLE,
        JOIN_TOKENS_TABLE, MAX_OUTBOX_EVENTS, OPS_EXTERNAL_AUTH_KEY, OPS_FEATURE_GATE_KEY,
        OPS_STATE, OUTBOX_EVENTS_TABLE, PARTITION_DIRECTORIES_TABLE, PLACEMENT_POLICIES_TABLE,
        QUARANTINE_CODEC, REBALANCE_THROTTLE_CODEC, REPLICA_GROUPS_TABLE, SCRUB_IOPS_CODEC,
        SHIELD_ALERTS_TOTAL_CODEC, SHIELD_POLICY_CODEC, SNAPSHOT_SCHEDULES_TABLE,
        TABLE_CATALOG_TABLE, TENANT_QUOTAS_TABLE, WORM_LOCK_CODEC,
        apply::{
            ops::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX},
            shield::{
                OPS_QUARANTINE_PREFIX, OPS_SHIELD_ALERTS_TOTAL_KEY, OPS_SHIELD_POLICY_KEY,
                OPS_WORM_LOCK_PREFIX,
            },
        },
        commands::RaftMeta,
        replication::log_last_cursor,
    },
};
use contracts::{
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{HookDlqEntry, HookUpsertRequest},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
};
use kv::{Database, ReadTransaction};
use model::Result;
use replication::CatchupLog;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

struct OpsStateEntries {
    scrub_iops_limits: BTreeMap<Arc<str>, Arc<ScrubIopsLimitRecord>>,
    rebalance_throttles: BTreeMap<Arc<str>, Arc<RebalanceThrottleRecord>>,
}

struct LoadedOpsState {
    feature_gate: ClusterFeatureGate,
    entries: OpsStateEntries,
    security: SecuritySnapshot,
}

pub(in crate::store) fn build_snapshot_from_db(
    db: &Database,
    meta: &RaftMeta,
    log: &CatchupLog,
) -> Result<ControllerReadSnapshot> {
    let tx = db.begin_read()?;
    let ops_state = load_ops_state(&tx)?;
    let topology = load_topology_snapshot(&tx, meta, log, ops_state.feature_gate)?;
    let catalog = load_catalog_snapshot(&tx)?;
    let ops = load_ops_snapshot(&tx, ops_state.entries)?;

    Ok(ControllerReadSnapshot {
        topology,
        catalog,
        ops,
        security: ops_state.security,
    })
}

fn load_topology_snapshot(
    tx: &ReadTransaction,
    meta: &RaftMeta,
    log: &CatchupLog,
    feature_gate: ClusterFeatureGate,
) -> Result<TopologySnapshot> {
    let ca_root = CA_STATE_TABLE.get_read(tx, CA_ROOT_KEY)?.map(Arc::new);
    let join_tokens =
        JOIN_TOKENS_TABLE.load_btree_map(tx, |rec: &JoinTokenRecord| rec.summary.token_id)?;
    let agents_by_replica = AGENTS_TABLE.load_btree_map(tx, |rec: &AgentRecord| rec.replica_id)?;
    let replica_groups =
        REPLICA_GROUPS_TABLE.load_btree_map(tx, |rec: &ReplicaGroupRecord| rec.group_id)?;

    let certs_tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
    let issued_certs_count = certs_tbl.len()? as usize;

    let placement_policies = PLACEMENT_POLICIES_TABLE
        .load_arc_map(tx, |p: &PlacementPolicyRecord| p.policy_id.as_str())?;

    let mut topology = TopologySnapshot {
        meta: meta.clone(),
        last_cursor: log_last_cursor(log, meta.applied_order, meta.applied_term),
        earliest_order: log.earliest_retained_order(),
        ca_root,
        join_tokens: Arc::new(join_tokens),
        join_token_summaries: Arc::new(Vec::new()),
        agents_by_replica: Arc::new(agents_by_replica),
        agents_by_node: Arc::new(BTreeMap::new()),
        agents_sorted: Arc::new(Vec::new()),
        replica_groups: Arc::new(replica_groups),
        placement_policies: Arc::new(placement_policies),
        issued_certs_count,
        feature_gate: Arc::new(feature_gate),
        delta_ring: EphemeralDeltaRing::default(),
    };
    topology.rebuild_join_token_summaries();
    topology.rebuild_agent_projections();
    Ok(topology)
}

fn load_catalog_snapshot(tx: &ReadTransaction) -> Result<CatalogSnapshot> {
    let mut table_catalog = TableCatalog::default();
    for schema in TABLE_CATALOG_TABLE.scan_read(tx)? {
        table_catalog
            .table_ids
            .insert(schema.id, schema.name.clone());
        table_catalog.tables.insert(schema.name.clone(), schema);
    }

    let mut partition_directory = PartitionDirectory::default();
    for dir in PARTITION_DIRECTORIES_TABLE.scan_read(tx)? {
        partition_directory.partitions.insert(dir.table_id, dir);
    }

    Ok(CatalogSnapshot {
        table_catalog: Arc::new(table_catalog),
        partition_directory: Arc::new(partition_directory),
    })
}

fn load_ops_snapshot(tx: &ReadTransaction, entries: OpsStateEntries) -> Result<OpsSnapshot> {
    let mut outbox = VecDeque::new();
    for rec in OUTBOX_EVENTS_TABLE.scan_read(tx)? {
        outbox.push_back(Arc::new(rec));
        while outbox.len() > MAX_OUTBOX_EVENTS {
            outbox.pop_front();
        }
    }

    let hooks = HOOK_CONFIGS_TABLE.load_arc_map(tx, |h: &HookUpsertRequest| h.id.as_str())?;
    let hook_dlq = HOOK_DLQ_TABLE.load_arc_map(tx, |e: &HookDlqEntry| e.entry_id.as_str())?;
    let quotas = TENANT_QUOTAS_TABLE.load_arc_map(tx, |q: &TenantQuota| q.tenant_id.as_str())?;
    let ilm_policies = ILM_POLICIES_TABLE.load_arc_map(tx, |p: &IlmPolicy| p.policy_id.as_str())?;
    let snapshot_schedules =
        SNAPSHOT_SCHEDULES_TABLE.load_arc_map(tx, |s: &SnapshotSchedule| s.schedule_id.as_str())?;

    Ok(OpsSnapshot {
        outbox: Arc::new(outbox),
        hooks: Arc::new(hooks),
        hook_dlq: Arc::new(hook_dlq),
        quotas: Arc::new(quotas),
        ilm_policies: Arc::new(ilm_policies),
        snapshot_schedules: Arc::new(snapshot_schedules),
        scrub_iops_limits: Arc::new(entries.scrub_iops_limits),
        rebalance_throttles: Arc::new(entries.rebalance_throttles),
    })
}

fn load_ops_state(tx: &ReadTransaction) -> Result<LoadedOpsState> {
    let ops_tbl = tx.open_table(OPS_STATE)?;
    let feature_gate = FEATURE_GATE_CODEC
        .get_from_read(&ops_tbl, OPS_FEATURE_GATE_KEY)?
        .unwrap_or_else(default_cluster_feature_gate);
    let external_auth = EXTERNAL_AUTH_CODEC
        .get_from_read(&ops_tbl, OPS_EXTERNAL_AUTH_KEY)?
        .unwrap_or_default();
    let shield_policy = SHIELD_POLICY_CODEC
        .get_from_read(&ops_tbl, OPS_SHIELD_POLICY_KEY)?
        .unwrap_or_default();
    let shield_suspected_alerts_total = SHIELD_ALERTS_TOTAL_CODEC
        .get_from_read(&ops_tbl, OPS_SHIELD_ALERTS_TOTAL_KEY)?
        .unwrap_or(0);

    let mut worm_locks = BTreeMap::new();
    let mut quarantined_principals = BTreeMap::new();
    let mut scrub_iops_limits = BTreeMap::new();
    let mut rebalance_throttles = BTreeMap::new();

    for row in ops_tbl.iter()? {
        let (k, v) = row?;
        let key_bytes = k.value();
        let val_bytes = v.value();
        if key_bytes.starts_with(OPS_WORM_LOCK_PREFIX) {
            WORM_LOCK_CODEC
                .insert_arc_entry(&mut worm_locks, val_bytes, |rec| rec.lock_id.clone())?;
        } else if key_bytes.starts_with(OPS_QUARANTINE_PREFIX) {
            QUARANTINE_CODEC.insert_arc_entry(&mut quarantined_principals, val_bytes, |rec| {
                rec.target.principal_id.clone()
            })?;
        } else if key_bytes.starts_with(OPS_SCRUB_IOPS_PREFIX) {
            SCRUB_IOPS_CODEC.insert_arc_entry(&mut scrub_iops_limits, val_bytes, |rec| {
                rec.target_node_id.clone()
            })?;
        } else if key_bytes.starts_with(OPS_REBALANCE_THROTTLE_PREFIX) {
            REBALANCE_THROTTLE_CODEC.insert_arc_entry(
                &mut rebalance_throttles,
                val_bytes,
                |rec| rec.target.clone(),
            )?;
        }
    }

    Ok(LoadedOpsState {
        feature_gate,
        entries: OpsStateEntries {
            scrub_iops_limits,
            rebalance_throttles,
        },
        security: SecuritySnapshot {
            external_auth: Arc::new(external_auth),
            shield_policy: Arc::new(shield_policy),
            worm_locks: Arc::new(worm_locks),
            quarantined_principals: Arc::new(quarantined_principals),
            shield_suspected_alerts_total,
        },
    })
}
