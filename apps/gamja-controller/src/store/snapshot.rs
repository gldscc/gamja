use super::{
    AGENTS, CA_ROOT_KEY, CA_STATE, ISSUED_CERTS, JOIN_TOKENS, PARTITION_DIRECTORIES, PLACEMENTS,
    REPLICA_GROUPS, TABLE_CATALOG, catchup::CatchupLog, commands::RaftMeta,
};
use crate::ca::{CaRootRecord, JoinTokenRecord};
use contracts::{
    controller::{AgentRecord, JoinTokenSummary, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use kv::Database;
use model::{Error, Result};
use std::collections::BTreeMap;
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
}

/// Incremental state changes produced by a single committed `WriteTransaction`.
#[derive(Default)]
pub(in crate::store) struct SnapshotDelta {
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_token: Option<JoinTokenRecord>,
    pub(in crate::store) agents: Vec<AgentRecord>,
    pub(in crate::store) replica_groups: Vec<ReplicaGroupRecord>,
    pub(in crate::store) placement: Option<([u8; 28], Placement)>,
    pub(in crate::store) issued_certs_count: Option<usize>,
    pub(in crate::store) upsert_tables: Vec<TableSchema>,
    pub(in crate::store) delete_tables: Vec<(TableId, String)>,
    pub(in crate::store) upsert_directories: Vec<PartitionDirectorySnapshot>,
    pub(in crate::store) delete_directories: Vec<TableId>,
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
        let mut next = self.with_cursor_and_meta(meta, log);
        if let Some(ca_root) = delta.ca_root {
            next.ca_root = Some(ca_root);
        }
        if let Some(tok) = delta.join_token {
            next.join_tokens.insert(tok.token_id, tok);
            next.rebuild_join_token_summaries();
        }
        if !delta.agents.is_empty() {
            for agent in delta.agents {
                next.agents_by_replica.insert(agent.replica_id, agent);
            }
            next.rebuild_agent_projections();
        }
        for group in delta.replica_groups {
            next.replica_groups.insert(group.group_id, group);
        }
        if let Some((key, placement)) = delta.placement {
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

    let ca_tbl = tx.open_table(CA_STATE)?;
    let ca_root = ca_tbl
        .get(CA_ROOT_KEY)?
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
    };
    snapshot.rebuild_join_token_summaries();
    snapshot.rebuild_agent_projections();
    Ok(snapshot)
}
