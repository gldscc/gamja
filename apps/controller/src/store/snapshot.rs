use super::{
    AGENTS, ISSUED_CERTS, JOIN_TOKENS, MAX_DELTA_RING, PARTITION_DIRECTORIES, PLACEMENT_POLICIES,
    PLACEMENTS, REPLICA_GROUPS, TABLE_CATALOG, catchup::CatchupLog, commands::RaftMeta,
};
use crate::ca::{CaRootRecord, JoinTokenRecord};
use contracts::{
    controller::{
        AgentRecord, JoinTokenSummary, PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use kv::Database;
use model::{Error, Result};
use std::collections::{BTreeMap, VecDeque};
use transport::control::Placement;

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
    };
    snapshot.rebuild_join_token_summaries();
    snapshot.rebuild_agent_projections();
    Ok(snapshot)
}
