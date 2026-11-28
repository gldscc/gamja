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
    apply_autorag::{
        OPS_AUTORAG_DLQ_PREFIX, OPS_AUTORAG_POLICY_PREFIX, OPS_AUTORAG_STATS_PREFIX,
        autorag_dlq_storage_id,
    },
    apply_branches::{OPS_BRANCH_PREFIX, decode_branch_ts_ops_key},
    apply_ops::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX},
    apply_projections::OPS_PROJECTION_PREFIX,
    apply_shield::{
        OPS_QUARANTINE_PREFIX, OPS_SHIELD_ALERTS_TOTAL_KEY, OPS_SHIELD_POLICY_KEY,
        OPS_WORM_LOCK_PREFIX,
    },
    catchup::CatchupLog,
    commands::{RaftMeta, StoredExternalAuthConfig, StoredHookConfig},
};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats},
    branch::BranchRef,
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableSchema},
    unified_view::ProjectionRef,
};
use kv::{Database, ReadTransaction, TableDefinition};
use model::{Error, Result};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use transport::control::{Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord};

fn load_arc_map<T: DeserializeOwned>(
    tx: &ReadTransaction,
    table: TableDefinition<&[u8], &[u8]>,
    err_msg: &'static str,
    key_fn: impl Fn(&T) -> &str,
) -> Result<BTreeMap<Arc<str>, Arc<T>>> {
    let tbl = tx.open_table(table)?;
    let mut out = BTreeMap::new();
    for row in tbl.iter()? {
        let (_, val) = row?;
        let rec: T =
            serde_json::from_slice(val.value()).map_err(|_| Error::Corruption(err_msg.into()))?;
        let key: Arc<str> = Arc::from(key_fn(&rec));
        out.insert(key, Arc::new(rec));
    }
    Ok(out)
}

pub(in crate::store) fn build_snapshot_from_db(
    db: &Database,
    meta: &RaftMeta,
    log: &CatchupLog,
) -> Result<ControllerReadSnapshot> {
    let tx = db.begin_read()?;

    let ca_tbl = tx.open_table(CA_STATE)?;
    let ca_root = ca_tbl
        .get(CA_ROOT_KEY)?
        .map(|val| {
            serde_json::from_slice::<CaRootRecord>(val.value())
                .map(Arc::new)
                .map_err(|_| Error::Corruption("corrupt ca_state root record".into()))
        })
        .transpose()?;

    let tok_tbl = tx.open_table(JOIN_TOKENS)?;
    let mut join_tokens = BTreeMap::new();
    for row in tok_tbl.iter()? {
        let (_, val) = row?;
        let rec: JoinTokenRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
        join_tokens.insert(rec.token_id, Arc::new(rec));
    }

    let agents_tbl = tx.open_table(AGENTS)?;
    let mut agents_by_replica = BTreeMap::new();
    for row in agents_tbl.iter()? {
        let (_, val) = row?;
        let rec: AgentRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
        agents_by_replica.insert(rec.replica_id, Arc::new(rec));
    }

    let grp_tbl = tx.open_table(REPLICA_GROUPS)?;
    let mut replica_groups = BTreeMap::new();
    for row in grp_tbl.iter()? {
        let (_, val) = row?;
        let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
        replica_groups.insert(rec.group_id, Arc::new(rec));
    }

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

    let placement_policies = load_arc_map(
        &tx,
        PLACEMENT_POLICIES,
        "corrupt placement_policies record",
        |p: &PlacementPolicyRecord| p.policy_id.as_str(),
    )?;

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
        &tx,
        HOOK_CONFIGS,
        "corrupt hook_configs record",
        |h: &StoredHookConfig| h.id.as_str(),
    )?;
    let hook_dlq = load_arc_map(
        &tx,
        HOOK_DLQ,
        "corrupt hook_dlq record",
        |e: &HookDlqEntry| e.entry_id.as_str(),
    )?;
    let quotas = load_arc_map(
        &tx,
        TENANT_QUOTAS,
        "corrupt tenant_quotas record",
        |q: &TenantQuota| q.tenant_id.as_str(),
    )?;
    let ilm_policies = load_arc_map(
        &tx,
        ILM_POLICIES,
        "corrupt ilm_policies record",
        |p: &IlmPolicy| p.policy_id.as_str(),
    )?;
    let snapshot_schedules = load_arc_map(
        &tx,
        SNAPSHOT_SCHEDULES,
        "corrupt snapshot_schedules record",
        |s: &SnapshotSchedule| s.schedule_id.as_str(),
    )?;

    let ops_tbl = tx.open_table(OPS_STATE)?;
    let feature_gate = ops_tbl
        .get(OPS_FEATURE_GATE_KEY)?
        .map(|val| {
            serde_json::from_slice::<ClusterFeatureGate>(val.value())
                .map_err(|_| Error::Corruption("corrupt ops_state feature_gate record".into()))
        })
        .transpose()?
        .unwrap_or_else(default_cluster_feature_gate);
    let external_auth = ops_tbl
        .get(OPS_EXTERNAL_AUTH_KEY)?
        .map(|val| {
            serde_json::from_slice::<StoredExternalAuthConfig>(val.value())
                .map_err(|_| Error::Corruption("corrupt ops_state external_auth record".into()))
        })
        .transpose()?
        .unwrap_or_default();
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
    let shield_policy = ops_tbl
        .get(OPS_SHIELD_POLICY_KEY)?
        .map(|val| {
            serde_json::from_slice::<ShieldPolicy>(val.value())
                .map_err(|_| Error::Corruption("corrupt ops_state shield_policy record".into()))
        })
        .transpose()?
        .unwrap_or_default();
    let shield_suspected_alerts_total = ops_tbl
        .get(OPS_SHIELD_ALERTS_TOTAL_KEY)?
        .map(|val| {
            serde_json::from_slice::<u64>(val.value()).map_err(|_| {
                Error::Corruption("corrupt ops_state shield_alerts_total record".into())
            })
        })
        .transpose()?
        .unwrap_or(0);
    for row in ops_tbl.iter()? {
        let (k, v) = row?;
        let key_bytes = k.value();
        if key_bytes.starts_with(OPS_BRANCH_PREFIX) {
            let rec: BranchRef = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state branch record".into()))?;
            let id: Arc<str> = Arc::from(rec.branch_id.as_str());
            branches.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_PROJECTION_PREFIX) {
            let rec: ProjectionRef = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state projection record".into()))?;
            let id: Arc<str> = Arc::from(rec.projection_id.as_str());
            projections.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_AUTORAG_POLICY_PREFIX) {
            let rec: AutoRagPolicy = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state autorag policy record".into()))?;
            let id: Arc<str> = Arc::from(rec.policy_id.as_str());
            autorag_policies.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_AUTORAG_STATS_PREFIX) {
            let rec: AutoRagStats = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state autorag stats record".into()))?;
            let id: Arc<str> = Arc::from(rec.policy_id.as_str());
            autorag_stats.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_AUTORAG_DLQ_PREFIX) {
            let rec: AutoRagDlqEntry = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state autorag dlq record".into()))?;
            let id: Arc<str> = Arc::from(autorag_dlq_storage_id(&rec.policy_id, &rec.entry_id));
            autorag_dlq.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_WORM_LOCK_PREFIX) {
            let rec: WormLockRecord = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state worm_lock record".into()))?;
            let id: Arc<str> = Arc::from(rec.lock_id.as_str());
            worm_locks.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_QUARANTINE_PREFIX) {
            let rec: QuarantinedPrincipal = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state quarantine record".into()))?;
            let id: Arc<str> = Arc::from(rec.principal_id.as_str());
            quarantined_principals.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_SCRUB_IOPS_PREFIX) {
            let rec: ScrubIopsLimitRecord = serde_json::from_slice(v.value())
                .map_err(|_| Error::Corruption("corrupt ops_state scrub_iops record".into()))?;
            let id: Arc<str> = Arc::from(rec.target_node_id.as_str());
            scrub_iops_limits.insert(id, Arc::new(rec));
        } else if key_bytes.starts_with(OPS_REBALANCE_THROTTLE_PREFIX) {
            let rec: RebalanceThrottleRecord = serde_json::from_slice(v.value()).map_err(|_| {
                Error::Corruption("corrupt ops_state rebalance_throttle record".into())
            })?;
            let id: Arc<str> = Arc::from(rec.target.as_str());
            rebalance_throttles.insert(id, Arc::new(rec));
        } else if let Some((ts, _)) = decode_branch_ts_ops_key(key_bytes)
            && let Ok(gen_bytes) = <[u8; 8]>::try_from(v.value())
        {
            let gen_num = u64::from_be_bytes(gen_bytes);
            branch_timestamps
                .entry(ts)
                .and_modify(|cur: &mut u64| *cur = (*cur).max(gen_num))
                .or_insert(gen_num);
        }
    }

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

    Ok(ControllerReadSnapshot {
        topology,
        catalog: CatalogSnapshot {
            table_catalog: Arc::new(table_catalog),
            partition_directory: Arc::new(partition_directory),
        },
        ops: OpsSnapshot {
            outbox: Arc::new(outbox),
            hooks: Arc::new(hooks),
            hook_dlq: Arc::new(hook_dlq),
            quotas: Arc::new(quotas),
            ilm_policies: Arc::new(ilm_policies),
            snapshot_schedules: Arc::new(snapshot_schedules),
            branches: Arc::new(branches),
            branch_timestamps: Arc::new(branch_timestamps),
            projections: Arc::new(projections),
            autorag_policies: Arc::new(autorag_policies),
            autorag_stats: Arc::new(autorag_stats),
            autorag_dlq: Arc::new(autorag_dlq),
            scrub_iops_limits: Arc::new(scrub_iops_limits),
            rebalance_throttles: Arc::new(rebalance_throttles),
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
