use super::{
    CatalogSnapshot, ControllerReadSnapshot, EphemeralDeltaRing, OpsSnapshot, PartitionDirectory,
    SecuritySnapshot, TableCatalog, TopologySnapshot, default_cluster_feature_gate,
};
use crate::ca::{CaRootRecord, JoinTokenRecord};
use crate::store::{
    AGENTS, CA_ROOT_KEY, CA_STATE, HOOK_CONFIGS, HOOK_DLQ, ILM_POLICIES, ISSUED_CERTS, JOIN_TOKENS,
    MAX_OUTBOX_EVENTS, OPS_EXTERNAL_AUTH_KEY, OPS_FEATURE_GATE_KEY, OPS_STATE, OUTBOX_EVENTS,
    PARTITION_DIRECTORIES, PLACEMENT_POLICIES, PLACEMENTS, REPLICA_GROUPS, SNAPSHOT_SCHEDULES,
    TABLE_CATALOG, TENANT_QUOTAS,
    apply::{
        autorag::{
            OPS_AUTORAG_DLQ_PREFIX, OPS_AUTORAG_POLICY_PREFIX, OPS_AUTORAG_STATS_PREFIX,
            autorag_dlq_storage_id,
        },
        branches::{OPS_BRANCH_PREFIX, decode_branch_ts_ops_key},
        ops::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX},
        projections::OPS_PROJECTION_PREFIX,
        shield::{
            OPS_QUARANTINE_PREFIX, OPS_SHIELD_ALERTS_TOTAL_KEY, OPS_SHIELD_POLICY_KEY,
            OPS_WORM_LOCK_PREFIX,
        },
    },
    catchup::CatchupLog,
    commands::{RaftMeta, StoredExternalAuthConfig},
};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats},
    branch::BranchRef,
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{HookDlqEntry, HookUpsertRequest, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableSchema},
    unified_view::ProjectionRef,
};
use kv::{Database, ReadOnlyTable, ReadTransaction, TableDefinition};
use model::{Error, Result};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use transport::control::{Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord};

fn load_optional_json<T: DeserializeOwned>(
    tbl: &ReadOnlyTable<&[u8], &[u8]>,
    key: &[u8],
    err_msg: &'static str,
) -> Result<Option<T>> {
    tbl.get(key)?
        .map(|val| {
            serde_json::from_slice::<T>(val.value()).map_err(|_| Error::Corruption(err_msg.into()))
        })
        .transpose()
}

fn load_btree_map<K: Ord, T: DeserializeOwned>(
    tx: &ReadTransaction,
    table: TableDefinition<&[u8], &[u8]>,
    err_msg: &'static str,
    key_fn: impl Fn(&T) -> K,
) -> Result<BTreeMap<K, Arc<T>>> {
    let tbl = tx.open_table(table)?;
    let mut out = BTreeMap::new();
    for row in tbl.iter()? {
        let (_, val) = row?;
        let rec: T =
            serde_json::from_slice(val.value()).map_err(|_| Error::Corruption(err_msg.into()))?;
        let key = key_fn(&rec);
        out.insert(key, Arc::new(rec));
    }
    Ok(out)
}

fn load_arc_map<T: DeserializeOwned>(
    tx: &ReadTransaction,
    table: TableDefinition<&[u8], &[u8]>,
    err_msg: &'static str,
    key_fn: impl Fn(&T) -> &str,
) -> Result<BTreeMap<Arc<str>, Arc<T>>> {
    load_btree_map(tx, table, err_msg, |rec| Arc::from(key_fn(rec)))
}

fn insert_ops_entry<T: DeserializeOwned>(
    map: &mut BTreeMap<Arc<str>, Arc<T>>,
    raw: &[u8],
    err_msg: &'static str,
    key_fn: impl FnOnce(&T) -> String,
) -> Result<()> {
    let rec: T = serde_json::from_slice(raw).map_err(|_| Error::Corruption(err_msg.into()))?;
    let id: Arc<str> = Arc::from(key_fn(&rec));
    map.insert(id, Arc::new(rec));
    Ok(())
}

struct OpsStateEntries {
    branches: BTreeMap<Arc<str>, Arc<BranchRef>>,
    branch_timestamps: BTreeMap<u64, u64>,
    projections: BTreeMap<Arc<str>, Arc<ProjectionRef>>,
    autorag_policies: BTreeMap<Arc<str>, Arc<AutoRagPolicy>>,
    autorag_stats: BTreeMap<Arc<str>, Arc<AutoRagStats>>,
    autorag_dlq: BTreeMap<Arc<str>, Arc<AutoRagDlqEntry>>,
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
    let ca_tbl = tx.open_table(CA_STATE)?;
    let ca_root =
        load_optional_json::<CaRootRecord>(&ca_tbl, CA_ROOT_KEY, "corrupt ca_state root record")?
            .map(Arc::new);

    let join_tokens = load_btree_map(
        tx,
        JOIN_TOKENS,
        "corrupt join_tokens record",
        |rec: &JoinTokenRecord| rec.summary.token_id,
    )?;
    let agents_by_replica =
        load_btree_map(tx, AGENTS, "corrupt agents record", |rec: &AgentRecord| {
            rec.replica_id
        })?;
    let replica_groups = load_btree_map(
        tx,
        REPLICA_GROUPS,
        "corrupt replica_groups record",
        |rec: &ReplicaGroupRecord| rec.group_id,
    )?;

    let plc_tbl = tx.open_table(PLACEMENTS)?;
    let mut placements = BTreeMap::new();
    for row in plc_tbl.iter()? {
        let (k, val) = row?;
        let key: [u8; 28] = k
            .value()
            .try_into()
            .map_err(|_| Error::Corruption("corrupt placements key length".into()))?;
        let rec: Placement = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt placements record".into()))?;
        placements.insert(key, Arc::new(rec));
    }

    let certs_tbl = tx.open_table(ISSUED_CERTS)?;
    let issued_certs_count = certs_tbl.len()? as usize;

    let placement_policies = load_arc_map(
        tx,
        PLACEMENT_POLICIES,
        "corrupt placement_policies record",
        |p: &PlacementPolicyRecord| p.policy_id.as_str(),
    )?;

    let mut topology = TopologySnapshot {
        meta: meta.clone(),
        last_cursor: log.last_cursor(meta.applied_order, meta.applied_term),
        earliest_order: log.earliest_order(),
        ca_root,
        join_tokens: Arc::new(join_tokens),
        join_token_summaries: Arc::new(Vec::new()),
        agents_by_replica: Arc::new(agents_by_replica),
        agents_by_node: Arc::new(BTreeMap::new()),
        agents_sorted: Arc::new(Vec::new()),
        replica_groups: Arc::new(replica_groups),
        placements: Arc::new(placements),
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
    let tables_tbl = tx.open_table(TABLE_CATALOG)?;
    let mut table_catalog = TableCatalog::default();
    for row in tables_tbl.iter()? {
        let (_, val) = row?;
        let schema: TableSchema = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt table_catalog record".into()))?;
        table_catalog
            .table_ids
            .insert(schema.id, schema.name.clone());
        table_catalog.tables.insert(schema.name.clone(), schema);
    }

    let dirs_tbl = tx.open_table(PARTITION_DIRECTORIES)?;
    let mut partition_directory = PartitionDirectory::default();
    for row in dirs_tbl.iter()? {
        let (_, val) = row?;
        let dir: PartitionDirectorySnapshot = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt partition_directories record".into()))?;
        partition_directory.partitions.insert(dir.table_id, dir);
    }

    Ok(CatalogSnapshot {
        table_catalog: Arc::new(table_catalog),
        partition_directory: Arc::new(partition_directory),
    })
}

fn load_ops_snapshot(tx: &ReadTransaction, entries: OpsStateEntries) -> Result<OpsSnapshot> {
    let outbox_tbl = tx.open_table(OUTBOX_EVENTS)?;
    let mut outbox = VecDeque::new();
    for row in outbox_tbl.iter()? {
        let (_, val) = row?;
        let rec: OutboxEventRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt outbox_events record".into()))?;
        outbox.push_back(Arc::new(rec));
        while outbox.len() > MAX_OUTBOX_EVENTS {
            outbox.pop_front();
        }
    }

    let hooks = load_arc_map(
        tx,
        HOOK_CONFIGS,
        "corrupt hook_configs record",
        |h: &HookUpsertRequest| h.id.as_str(),
    )?;
    let hook_dlq = load_arc_map(
        tx,
        HOOK_DLQ,
        "corrupt hook_dlq record",
        |e: &HookDlqEntry| e.entry_id.as_str(),
    )?;
    let quotas = load_arc_map(
        tx,
        TENANT_QUOTAS,
        "corrupt tenant_quotas record",
        |q: &TenantQuota| q.tenant_id.as_str(),
    )?;
    let ilm_policies = load_arc_map(
        tx,
        ILM_POLICIES,
        "corrupt ilm_policies record",
        |p: &IlmPolicy| p.policy_id.as_str(),
    )?;
    let snapshot_schedules = load_arc_map(
        tx,
        SNAPSHOT_SCHEDULES,
        "corrupt snapshot_schedules record",
        |s: &SnapshotSchedule| s.schedule_id.as_str(),
    )?;

    Ok(OpsSnapshot {
        outbox: Arc::new(outbox),
        hooks: Arc::new(hooks),
        hook_dlq: Arc::new(hook_dlq),
        quotas: Arc::new(quotas),
        ilm_policies: Arc::new(ilm_policies),
        snapshot_schedules: Arc::new(snapshot_schedules),
        branches: Arc::new(entries.branches),
        branch_timestamps: Arc::new(entries.branch_timestamps),
        projections: Arc::new(entries.projections),
        autorag_policies: Arc::new(entries.autorag_policies),
        autorag_stats: Arc::new(entries.autorag_stats),
        autorag_dlq: Arc::new(entries.autorag_dlq),
        scrub_iops_limits: Arc::new(entries.scrub_iops_limits),
        rebalance_throttles: Arc::new(entries.rebalance_throttles),
    })
}

fn load_ops_state(tx: &ReadTransaction) -> Result<LoadedOpsState> {
    let ops_tbl = tx.open_table(OPS_STATE)?;
    let feature_gate = load_optional_json::<ClusterFeatureGate>(
        &ops_tbl,
        OPS_FEATURE_GATE_KEY,
        "corrupt ops_state feature_gate record",
    )?
    .unwrap_or_else(default_cluster_feature_gate);
    let external_auth = load_optional_json::<StoredExternalAuthConfig>(
        &ops_tbl,
        OPS_EXTERNAL_AUTH_KEY,
        "corrupt ops_state external_auth record",
    )?
    .unwrap_or_default();
    let shield_policy = load_optional_json::<ShieldPolicy>(
        &ops_tbl,
        OPS_SHIELD_POLICY_KEY,
        "corrupt ops_state shield_policy record",
    )?
    .unwrap_or_default();
    let shield_suspected_alerts_total = load_optional_json::<u64>(
        &ops_tbl,
        OPS_SHIELD_ALERTS_TOTAL_KEY,
        "corrupt ops_state shield_alerts_total record",
    )?
    .unwrap_or(0);

    let mut branches = BTreeMap::new();
    let mut branch_timestamps = BTreeMap::new();
    let mut projections = BTreeMap::new();
    let mut autorag_policies = BTreeMap::new();
    let mut autorag_stats = BTreeMap::new();
    let mut autorag_dlq = BTreeMap::new();
    let mut worm_locks = BTreeMap::new();
    let mut quarantined_principals = BTreeMap::new();
    let mut scrub_iops_limits = BTreeMap::new();
    let mut rebalance_throttles = BTreeMap::new();

    for row in ops_tbl.iter()? {
        let (k, v) = row?;
        let key_bytes = k.value();
        let val_bytes = v.value();
        if key_bytes.starts_with(OPS_BRANCH_PREFIX) {
            insert_ops_entry(
                &mut branches,
                val_bytes,
                "corrupt ops_state branch record",
                |rec: &BranchRef| rec.branch_id.as_str().to_owned(),
            )?;
        } else if key_bytes.starts_with(OPS_PROJECTION_PREFIX) {
            insert_ops_entry(
                &mut projections,
                val_bytes,
                "corrupt ops_state projection record",
                |rec: &ProjectionRef| rec.projection_id.as_str().to_owned(),
            )?;
        } else if key_bytes.starts_with(OPS_AUTORAG_POLICY_PREFIX) {
            insert_ops_entry(
                &mut autorag_policies,
                val_bytes,
                "corrupt ops_state autorag policy record",
                |rec: &AutoRagPolicy| rec.policy_id.clone(),
            )?;
        } else if key_bytes.starts_with(OPS_AUTORAG_STATS_PREFIX) {
            insert_ops_entry(
                &mut autorag_stats,
                val_bytes,
                "corrupt ops_state autorag stats record",
                |rec: &AutoRagStats| rec.policy_id.clone(),
            )?;
        } else if key_bytes.starts_with(OPS_AUTORAG_DLQ_PREFIX) {
            insert_ops_entry(
                &mut autorag_dlq,
                val_bytes,
                "corrupt ops_state autorag dlq record",
                |rec: &AutoRagDlqEntry| autorag_dlq_storage_id(&rec.policy_id, &rec.entry_id),
            )?;
        } else if key_bytes.starts_with(OPS_WORM_LOCK_PREFIX) {
            insert_ops_entry(
                &mut worm_locks,
                val_bytes,
                "corrupt ops_state worm_lock record",
                |rec: &WormLockRecord| rec.lock_id.clone(),
            )?;
        } else if key_bytes.starts_with(OPS_QUARANTINE_PREFIX) {
            insert_ops_entry(
                &mut quarantined_principals,
                val_bytes,
                "corrupt ops_state quarantine record",
                |rec: &QuarantinedPrincipal| rec.target.principal_id.clone(),
            )?;
        } else if key_bytes.starts_with(OPS_SCRUB_IOPS_PREFIX) {
            insert_ops_entry(
                &mut scrub_iops_limits,
                val_bytes,
                "corrupt ops_state scrub_iops record",
                |rec: &ScrubIopsLimitRecord| rec.target_node_id.clone(),
            )?;
        } else if key_bytes.starts_with(OPS_REBALANCE_THROTTLE_PREFIX) {
            insert_ops_entry(
                &mut rebalance_throttles,
                val_bytes,
                "corrupt ops_state rebalance_throttle record",
                |rec: &RebalanceThrottleRecord| rec.target.clone(),
            )?;
        } else if let Some((ts, _)) = decode_branch_ts_ops_key(key_bytes)
            && let Ok(gen_bytes) = <[u8; 8]>::try_from(val_bytes)
        {
            let gen_num = u64::from_be_bytes(gen_bytes);
            branch_timestamps
                .entry(ts)
                .and_modify(|cur: &mut u64| *cur = (*cur).max(gen_num))
                .or_insert(gen_num);
        }
    }

    Ok(LoadedOpsState {
        feature_gate,
        entries: OpsStateEntries {
            branches,
            branch_timestamps,
            projections,
            autorag_policies,
            autorag_stats,
            autorag_dlq,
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
