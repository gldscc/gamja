use super::{
    AGENTS, HOOK_CONFIGS, HOOK_DLQ, ILM_POLICIES, ISSUED_CERTS, JOIN_TOKENS, MAX_DELTA_RING,
    MAX_OUTBOX_EVENTS, OPS_FEATURE_GATE_KEY, OPS_STATE, OUTBOX_EVENTS, PARTITION_DIRECTORIES,
    PLACEMENT_POLICIES, PLACEMENTS, REPLICA_GROUPS, SNAPSHOT_SCHEDULES, TABLE_CATALOG,
    TENANT_QUOTAS,
    catchup::CatchupLog,
    commands::{RaftMeta, StoredHookConfig},
};
use crate::ca::{CaRootRecord, JoinTokenRecord};
use contracts::{
    controller::{
        AgentRecord, JoinTokenSummary, PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta,
    },
    events::{HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use kv::Database;
use model::{Error, Result};
use std::collections::{BTreeMap, VecDeque};
use transport::control::Placement;

pub fn default_cluster_feature_gate() -> ClusterFeatureGate {
    ClusterFeatureGate {
        min_node_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_features: vec![
            "cluster_map_epoch_v1".into(),
            "events_outbox_v1".into(),
            "hooks_v1".into(),
            "zero_knob_v1".into(),
            "telemetry_ring_v1".into(),
        ],
        active_features: vec!["cluster_map_epoch_v1".into()],
    }
}

/// Wait-free read projection of all quorum-committed table schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableCatalog {
    pub tables: BTreeMap<String, TableSchema>,
    pub table_ids: BTreeMap<TableId, String>,
}

/// Wait-free read projection of all quorum-committed table partition directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionDirectory {
    pub partitions: BTreeMap<TableId, PartitionDirectorySnapshot>,
}

/// Immutable wait-free read projection published atomically via `ArcSwap` after committed mutations.
#[derive(Clone, Debug)]
pub(in crate::store) struct ControllerReadSnapshot {
    pub(in crate::store) meta: RaftMeta,
    pub(in crate::store) last_cursor: (u64, AuthorityTerm),
    pub(in crate::store) earliest_order: u64,
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_tokens: BTreeMap<[u8; 16], JoinTokenRecord>,
    pub(in crate::store) join_token_summaries: Vec<JoinTokenSummary>,
    pub(in crate::store) agents_by_replica: BTreeMap<ReplicaId, AgentRecord>,
    pub(in crate::store) agents_by_node: BTreeMap<String, AgentRecord>,
    pub(in crate::store) agents_sorted: Vec<AgentRecord>,
    pub(in crate::store) replica_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord>,
    pub(in crate::store) placements: BTreeMap<[u8; 28], Placement>,
    pub(in crate::store) issued_certs_count: usize,
    pub(in crate::store) table_catalog: TableCatalog,
    pub(in crate::store) partition_directory: PartitionDirectory,
    pub(in crate::store) placement_policies: BTreeMap<String, PlacementPolicyRecord>,
    pub(in crate::store) delta_ring: VecDeque<TopologyDelta>,
    pub(in crate::store) max_delta_ring: usize,
    pub(in crate::store) outbox: VecDeque<OutboxEventRecord>,
    pub(in crate::store) hooks: BTreeMap<String, StoredHookConfig>,
    pub(in crate::store) hook_dlq: BTreeMap<String, HookDlqEntry>,
    pub(in crate::store) quotas: BTreeMap<String, TenantQuota>,
    pub(in crate::store) ilm_policies: BTreeMap<String, IlmPolicy>,
    pub(in crate::store) snapshot_schedules: BTreeMap<String, SnapshotSchedule>,
    pub(in crate::store) feature_gate: ClusterFeatureGate,
}

impl Default for ControllerReadSnapshot {
    fn default() -> Self {
        Self {
            meta: RaftMeta::default(),
            last_cursor: (0, AuthorityTerm::ZERO),
            earliest_order: 0,
            ca_root: None,
            join_tokens: BTreeMap::new(),
            join_token_summaries: Vec::new(),
            agents_by_replica: BTreeMap::new(),
            agents_by_node: BTreeMap::new(),
            agents_sorted: Vec::new(),
            replica_groups: BTreeMap::new(),
            placements: BTreeMap::new(),
            issued_certs_count: 0,
            table_catalog: TableCatalog::default(),
            partition_directory: PartitionDirectory::default(),
            placement_policies: BTreeMap::new(),
            delta_ring: VecDeque::new(),
            max_delta_ring: MAX_DELTA_RING,
            outbox: VecDeque::new(),
            hooks: BTreeMap::new(),
            hook_dlq: BTreeMap::new(),
            quotas: BTreeMap::new(),
            ilm_policies: BTreeMap::new(),
            snapshot_schedules: BTreeMap::new(),
            feature_gate: default_cluster_feature_gate(),
        }
    }
}

impl PartialEq for ControllerReadSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.meta == other.meta
            && self.last_cursor == other.last_cursor
            && self.earliest_order == other.earliest_order
            && self.ca_root == other.ca_root
            && self.join_tokens == other.join_tokens
            && self.join_token_summaries == other.join_token_summaries
            && self.agents_by_replica == other.agents_by_replica
            && self.agents_by_node == other.agents_by_node
            && self.agents_sorted == other.agents_sorted
            && self.replica_groups == other.replica_groups
            && self.placements == other.placements
            && self.issued_certs_count == other.issued_certs_count
            && self.table_catalog == other.table_catalog
            && self.partition_directory == other.partition_directory
            && self.placement_policies == other.placement_policies
            && self.outbox == other.outbox
            && self.hooks == other.hooks
            && self.hook_dlq == other.hook_dlq
            && self.quotas == other.quotas
            && self.ilm_policies == other.ilm_policies
            && self.snapshot_schedules == other.snapshot_schedules
            && self.feature_gate == other.feature_gate
    }
}

impl Eq for ControllerReadSnapshot {}

/// Incremental state changes produced by a single committed `WriteTransaction`.
#[derive(Default)]
pub(in crate::store) struct SnapshotDelta {
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_tokens: Vec<JoinTokenRecord>,
    pub(in crate::store) evicted_tokens: Vec<[u8; 16]>,
    pub(in crate::store) agents: Vec<AgentRecord>,
    pub(in crate::store) removed_agents: Vec<ReplicaId>,
    pub(in crate::store) replica_groups: Vec<ReplicaGroupRecord>,
    pub(in crate::store) removed_groups: Vec<ReplicaGroupId>,
    pub(in crate::store) unavailable_replicas: Vec<ReplicaId>,
    pub(in crate::store) placements: Vec<([u8; 28], Placement)>,
    pub(in crate::store) issued_certs_count: Option<usize>,
    pub(in crate::store) upsert_tables: Vec<TableSchema>,
    pub(in crate::store) delete_tables: Vec<(TableId, String)>,
    pub(in crate::store) upsert_directories: Vec<PartitionDirectorySnapshot>,
    pub(in crate::store) delete_directories: Vec<TableId>,
    pub(in crate::store) upsert_policies: Vec<PlacementPolicyRecord>,
    pub(in crate::store) outbox_events: Vec<OutboxEventRecord>,
    pub(in crate::store) upsert_hooks: Vec<StoredHookConfig>,
    pub(in crate::store) delete_hooks: Vec<String>,
    pub(in crate::store) upsert_hook_dlq: Vec<HookDlqEntry>,
    pub(in crate::store) delete_hook_dlq: Vec<String>,
    pub(in crate::store) upsert_quotas: Vec<TenantQuota>,
    pub(in crate::store) upsert_ilm_policies: Vec<IlmPolicy>,
    pub(in crate::store) upsert_snapshot_schedules: Vec<SnapshotSchedule>,
    pub(in crate::store) feature_gate: Option<ClusterFeatureGate>,
}

impl SnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        if let Some(ca) = other.ca_root {
            self.ca_root = Some(ca);
        }
        self.join_tokens.extend(other.join_tokens);
        self.evicted_tokens.extend(other.evicted_tokens);
        self.agents.extend(other.agents);
        self.removed_agents.extend(other.removed_agents);
        self.replica_groups.extend(other.replica_groups);
        self.removed_groups.extend(other.removed_groups);
        self.unavailable_replicas.extend(other.unavailable_replicas);
        self.placements.extend(other.placements);
        if let Some(cnt) = other.issued_certs_count {
            self.issued_certs_count = Some(cnt);
        }
        self.upsert_tables.extend(other.upsert_tables);
        self.delete_tables.extend(other.delete_tables);
        self.upsert_directories.extend(other.upsert_directories);
        self.delete_directories.extend(other.delete_directories);
        self.upsert_policies.extend(other.upsert_policies);
        self.outbox_events.extend(other.outbox_events);
        self.upsert_hooks.extend(other.upsert_hooks);
        self.delete_hooks.extend(other.delete_hooks);
        self.upsert_hook_dlq.extend(other.upsert_hook_dlq);
        self.delete_hook_dlq.extend(other.delete_hook_dlq);
        self.upsert_quotas.extend(other.upsert_quotas);
        self.upsert_ilm_policies.extend(other.upsert_ilm_policies);
        self.upsert_snapshot_schedules
            .extend(other.upsert_snapshot_schedules);
        if let Some(gate) = other.feature_gate {
            self.feature_gate = Some(gate);
        }
    }
}

impl ControllerReadSnapshot {
    pub(in crate::store) fn with_cursor_and_meta(&self, meta: &RaftMeta, log: &CatchupLog) -> Self {
        let mut next = self.clone();
        next.meta = meta.clone();
        next.last_cursor = log.last_cursor(meta.applied_order, meta.applied_term);
        next.earliest_order = log.earliest_order();
        next
    }

    pub(in crate::store) fn apply_delta(
        &self,
        meta: &RaftMeta,
        log: &CatchupLog,
        delta: SnapshotDelta,
    ) -> Self {
        let prev_revision = self.meta.revision;
        let mut next = self.with_cursor_and_meta(meta, log);
        if let Some(ca_root) = delta.ca_root {
            next.ca_root = Some(ca_root);
        }
        let mut tokens_changed = false;
        for tok in delta.join_tokens {
            next.join_tokens.insert(tok.token_id, tok);
            tokens_changed = true;
        }
        for tok_id in delta.evicted_tokens {
            if next.join_tokens.remove(&tok_id).is_some() {
                tokens_changed = true;
            }
        }
        if tokens_changed {
            next.rebuild_join_token_summaries();
        }
        let mut agents_changed = false;
        for replica_id in &delta.removed_agents {
            if next.agents_by_replica.remove(replica_id).is_some() {
                agents_changed = true;
            }
        }
        let mut dedup_agents: BTreeMap<ReplicaId, AgentRecord> = BTreeMap::new();
        for agent in delta.agents {
            dedup_agents.insert(agent.replica_id, agent.clone());
            next.agents_by_replica.insert(agent.replica_id, agent);
            agents_changed = true;
        }
        if agents_changed {
            next.rebuild_agent_projections();
        }
        for gid in &delta.removed_groups {
            next.replica_groups.remove(gid);
        }
        let mut dedup_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord> = BTreeMap::new();
        for group in delta.replica_groups {
            dedup_groups.insert(group.group_id, group.clone());
            next.replica_groups.insert(group.group_id, group);
        }
        for (key, placement) in delta.placements {
            next.placements.insert(key, placement);
        }
        if let Some(count) = delta.issued_certs_count {
            next.issued_certs_count = count;
        }
        for (table_id, name) in delta.delete_tables {
            next.table_catalog.tables.remove(&name);
            next.table_catalog.table_ids.remove(&table_id);
        }
        for schema in delta.upsert_tables {
            next.table_catalog
                .table_ids
                .insert(schema.id, schema.name.clone());
            next.table_catalog
                .tables
                .insert(schema.name.clone(), schema);
        }
        for table_id in delta.delete_directories {
            next.partition_directory.partitions.remove(&table_id);
        }
        for dir in delta.upsert_directories {
            next.partition_directory
                .partitions
                .insert(dir.table_id, dir);
        }
        for policy in delta.upsert_policies {
            next.placement_policies
                .insert(policy.policy_id.clone(), policy);
        }
        for evt in delta.outbox_events {
            next.outbox.push_back(evt);
            while next.outbox.len() > MAX_OUTBOX_EVENTS {
                next.outbox.pop_front();
            }
        }
        for id in delta.delete_hooks {
            next.hooks.remove(&id);
        }
        for hook in delta.upsert_hooks {
            next.hooks.insert(hook.id.clone(), hook);
        }
        for id in delta.delete_hook_dlq {
            next.hook_dlq.remove(&id);
        }
        for entry in delta.upsert_hook_dlq {
            next.hook_dlq.insert(entry.entry_id.clone(), entry);
        }
        for quota in delta.upsert_quotas {
            next.quotas.insert(quota.tenant_id.clone(), quota);
        }
        for policy in delta.upsert_ilm_policies {
            next.ilm_policies.insert(policy.policy_id.clone(), policy);
        }
        for sched in delta.upsert_snapshot_schedules {
            next.snapshot_schedules
                .insert(sched.schedule_id.clone(), sched);
        }
        if let Some(gate) = delta.feature_gate {
            next.feature_gate = gate;
        }

        if meta.revision > prev_revision {
            let mut unavailable = delta.unavailable_replicas;
            unavailable.sort();
            unavailable.dedup();
            let topo_delta = TopologyDelta {
                from_revision: prev_revision,
                to_revision: meta.revision,
                epoch: meta.cluster_epoch,
                upserted_agents: dedup_agents.into_values().collect(),
                removed_agents: delta.removed_agents,
                upserted_groups: dedup_groups.into_values().collect(),
                removed_groups: delta.removed_groups,
                unavailable_replicas: unavailable,
                requires_full_resync: false,
            };
            next.delta_ring.push_back(topo_delta);
            while next.delta_ring.len() > next.max_delta_ring.max(1) {
                next.delta_ring.pop_front();
            }
        }
        next
    }

    fn rebuild_join_token_summaries(&mut self) {
        let mut out: Vec<JoinTokenSummary> = self
            .join_tokens
            .values()
            .map(JoinTokenRecord::summary)
            .collect();
        out.sort_by_key(|s| (s.created_at_ms, s.token_id));
        self.join_token_summaries = out;
    }

    fn rebuild_agent_projections(&mut self) {
        let mut sorted: Vec<AgentRecord> = self.agents_by_replica.values().cloned().collect();
        sorted.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let mut by_node = BTreeMap::new();
        for agent in &sorted {
            by_node
                .entry(agent.node_id.clone())
                .or_insert_with(|| agent.clone());
        }
        self.agents_sorted = sorted;
        self.agents_by_node = by_node;
    }
}

pub(in crate::store) fn build_snapshot_from_db(
    db: &Database,
    meta: &RaftMeta,
    log: &CatchupLog,
) -> Result<ControllerReadSnapshot> {
    let tx = db.begin_read()?;

    let ca_tbl = tx.open_table(super::CA_STATE)?;
    let ca_root = ca_tbl
        .get(super::CA_ROOT_KEY)?
        .map(|val| {
            serde_json::from_slice::<CaRootRecord>(val.value())
                .map_err(|_| Error::Corruption("corrupt ca_state root record".into()))
        })
        .transpose()?;

    let tok_tbl = tx.open_table(JOIN_TOKENS)?;
    let mut join_tokens = BTreeMap::new();
    for row in tok_tbl.iter()? {
        let (_, val) = row?;
        let rec: JoinTokenRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
        join_tokens.insert(rec.token_id, rec);
    }

    let agents_tbl = tx.open_table(AGENTS)?;
    let mut agents_by_replica = BTreeMap::new();
    for row in agents_tbl.iter()? {
        let (_, val) = row?;
        let rec: AgentRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
        agents_by_replica.insert(rec.replica_id, rec);
    }

    let grp_tbl = tx.open_table(REPLICA_GROUPS)?;
    let mut replica_groups = BTreeMap::new();
    for row in grp_tbl.iter()? {
        let (_, val) = row?;
        let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
        replica_groups.insert(rec.group_id, rec);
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
        placements.insert(key, rec);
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

    let pol_tbl = tx.open_table(PLACEMENT_POLICIES)?;
    let mut placement_policies = BTreeMap::new();
    for row in pol_tbl.iter()? {
        let (_, val) = row?;
        let pol: PlacementPolicyRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt placement_policies record".into()))?;
        placement_policies.insert(pol.policy_id.clone(), pol);
    }

    let outbox_tbl = tx.open_table(OUTBOX_EVENTS)?;
    let mut outbox = VecDeque::new();
    for row in outbox_tbl.iter()? {
        let (_, val) = row?;
        let rec: OutboxEventRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt outbox_events record".into()))?;
        outbox.push_back(rec);
        while outbox.len() > MAX_OUTBOX_EVENTS {
            outbox.pop_front();
        }
    }

    let hooks_tbl = tx.open_table(HOOK_CONFIGS)?;
    let mut hooks = BTreeMap::new();
    for row in hooks_tbl.iter()? {
        let (_, val) = row?;
        let rec: StoredHookConfig = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt hook_configs record".into()))?;
        hooks.insert(rec.id.clone(), rec);
    }

    let dlq_tbl = tx.open_table(HOOK_DLQ)?;
    let mut hook_dlq = BTreeMap::new();
    for row in dlq_tbl.iter()? {
        let (_, val) = row?;
        let rec: HookDlqEntry = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt hook_dlq record".into()))?;
        hook_dlq.insert(rec.entry_id.clone(), rec);
    }

    let quotas_tbl = tx.open_table(TENANT_QUOTAS)?;
    let mut quotas = BTreeMap::new();
    for row in quotas_tbl.iter()? {
        let (_, val) = row?;
        let rec: TenantQuota = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt tenant_quotas record".into()))?;
        quotas.insert(rec.tenant_id.clone(), rec);
    }

    let ilm_tbl = tx.open_table(ILM_POLICIES)?;
    let mut ilm_policies = BTreeMap::new();
    for row in ilm_tbl.iter()? {
        let (_, val) = row?;
        let rec: IlmPolicy = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt ilm_policies record".into()))?;
        ilm_policies.insert(rec.policy_id.clone(), rec);
    }

    let sched_tbl = tx.open_table(SNAPSHOT_SCHEDULES)?;
    let mut snapshot_schedules = BTreeMap::new();
    for row in sched_tbl.iter()? {
        let (_, val) = row?;
        let rec: SnapshotSchedule = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt snapshot_schedules record".into()))?;
        snapshot_schedules.insert(rec.schedule_id.clone(), rec);
    }

    let ops_tbl = tx.open_table(OPS_STATE)?;
    let feature_gate = ops_tbl
        .get(OPS_FEATURE_GATE_KEY)?
        .map(|val| {
            serde_json::from_slice::<ClusterFeatureGate>(val.value())
                .map_err(|_| Error::Corruption("corrupt ops_state feature_gate record".into()))
        })
        .transpose()?
        .unwrap_or_else(default_cluster_feature_gate);

    let mut snapshot = ControllerReadSnapshot {
        meta: meta.clone(),
        last_cursor: log.last_cursor(meta.applied_order, meta.applied_term),
        earliest_order: log.earliest_order(),
        ca_root,
        join_tokens,
        join_token_summaries: Vec::new(),
        agents_by_replica,
        agents_by_node: BTreeMap::new(),
        agents_sorted: Vec::new(),
        replica_groups,
        placements,
        issued_certs_count,
        table_catalog,
        partition_directory,
        placement_policies,
        delta_ring: VecDeque::new(),
        max_delta_ring: MAX_DELTA_RING,
        outbox,
        hooks,
        hook_dlq,
        quotas,
        ilm_policies,
        snapshot_schedules,
        feature_gate,
    };
    snapshot.rebuild_join_token_summaries();
    snapshot.rebuild_agent_projections();
    Ok(snapshot)
}
