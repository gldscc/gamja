//! Stateless `ClusterProvider` implementing `dashboard::provider::Provider` over
//! `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()` (zero local storage state).

use crate::{
    encode_hex,
    registry_view::RemoteRegistryView,
    table_view::{TableClusterTelemetry, TableOverviewView, collect_table_observability},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use contracts::{
    agent::{
        AgentAdmin, AgentTelemetry, DeviceOpRequest, DeviceTelemetry, DiskGcStats,
        ElasticMemoryStats, NodeState,
    },
    controller::{ControllerPeerStatus, JoinTokenSummary},
    replication::{ReplicaId, ReplicationStatus, quorum_size},
    usage::{
        MAX_USAGE_SPACES, StorageUsageProvider, StorageUsageReport, StorageUsageSummary,
        UsageScope, sort_spaces,
    },
};
use dashboard::{
    management::{Command, Outcome},
    model::*,
    provider::{PerformanceWindow, Provider, now_ms},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use transport::{AgentPool, ControllerClient};

const DEFAULT_SNAPSHOT_PIN_TTL_SECS: u64 = 1_800;
const USAGE_CACHE_TTL: Duration = Duration::from_secs(15);
const DEFAULT_MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_DIRS: usize = 256;
const DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO: usize = 64;
const MAX_SNAPSHOT_USAGE_BYTES: usize = 18 * 1024;

/// Bounded per-storage logical usage aggregator across buckets, file shares, and OCI registry.
/// Carries no identity claims and makes no authorization decisions.
pub struct ConsoleUsageProvider {
    buckets: Arc<RemoteBucketStorage>,
    shares: Arc<RemoteFileShareStorage>,
    registry: Option<Arc<RemoteRegistryView>>,
    max_bucket_items: usize,
    max_share_items: usize,
    max_share_dirs: usize,
    max_registry_images: usize,
}

impl ConsoleUsageProvider {
    pub fn new(
        buckets: Arc<RemoteBucketStorage>,
        shares: Arc<RemoteFileShareStorage>,
        registry: Option<Arc<RemoteRegistryView>>,
    ) -> Self {
        Self {
            buckets,
            shares,
            registry,
            max_bucket_items: DEFAULT_MAX_BUCKET_SCAN_ITEMS,
            max_share_items: DEFAULT_MAX_SHARE_SCAN_ITEMS,
            max_share_dirs: DEFAULT_MAX_SHARE_SCAN_DIRS,
            max_registry_images: DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO,
        }
    }

    pub fn with_bounds(
        mut self,
        max_bucket_items: usize,
        max_share_items: usize,
        max_share_dirs: usize,
        max_registry_images: usize,
    ) -> Self {
        self.max_bucket_items = max_bucket_items.max(1);
        self.max_share_items = max_share_items.max(1);
        self.max_share_dirs = max_share_dirs.max(1);
        self.max_registry_images = max_registry_images.max(1);
        self
    }
}

impl StorageUsageProvider for ConsoleUsageProvider {
    fn collect_usage(&self, scope: &UsageScope) -> Result<StorageUsageReport> {
        let mut spaces = Vec::new();
        let mut list_truncated = false;

        if scope.buckets.as_deref() != Some(&[]) {
            match self
                .buckets
                .collect_usage(scope.buckets.as_deref(), self.max_bucket_items)
            {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        if scope.shares.as_deref() != Some(&[]) {
            match self.shares.collect_usage(
                scope.shares.as_deref(),
                self.max_share_items,
                self.max_share_dirs,
            ) {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        if let Some(reg) = &self.registry
            && scope.registries.as_deref() != Some(&[])
        {
            match reg.collect_usage(
                scope.registries.as_deref(),
                MAX_USAGE_SPACES,
                self.max_registry_images,
            ) {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        sort_spaces(&mut spaces);
        if spaces.len() > MAX_USAGE_SPACES {
            spaces.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let summary = StorageUsageSummary::from_spaces(&spaces, list_truncated, now_ms());
        Ok(StorageUsageReport { summary, spaces })
    }
}

/// Per-member Tier 1 replication health and lag view inside [`ReplicaGroupView`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaMemberView {
    pub replica_id: String,
    pub node_id: String,
    pub role: String,
    pub node_state: NodeState,
    pub reachable: bool,
    pub term: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub lag: u64,
}

/// Tier 1 quorum group & auto-failover telemetry view returned by `/console/api/cluster/snapshot`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaGroupView {
    pub group_id: String,
    pub leader_replica: String,
    pub leader_node_id: Option<String>,
    pub term: u64,
    pub quorum_size: usize,
    pub members: Vec<ReplicaMemberView>,
    pub erasure: Option<String>,
    pub last_promotion_ms: u64,
    pub sub_quorum_fail_closed: bool,
}

/// Rich cluster observability snapshot returned by `GET /console/api/cluster/snapshot`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterView {
    pub mode: String,
    pub cluster_id: String,
    pub revision: u64,
    pub term: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub leader_addr: String,
    pub quorum_size: usize,
    pub ca_sha256_pin: String,
    pub active_join_tokens: usize,
    pub issued_certs_count: usize,
    pub audit_head_seq: u64,
    pub audit_head_hash: String,
    pub captured_at_ms: u64,
    pub controllers: Vec<ControllerPeerStatus>,
    pub replica_groups: Vec<ReplicaGroupView>,
    pub join_tokens: Vec<JoinTokenSummary>,
    pub agents: Vec<AgentCardView>,
    #[serde(default)]
    pub tables: Vec<TableOverviewView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_telemetry: Option<TableClusterTelemetry>,
}

/// Per-agent observability card combining Disk/GC, S3-FIFO/Elastic memory, and Replication/EC metrics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentCardView {
    pub replica_id: String,
    pub group_id: Option<String>,
    pub node_id: String,
    pub pool_id: String,
    pub rack: String,
    pub rpc_addr: String,
    pub metrics_addr: Option<String>,
    pub role: String,
    pub node_state: NodeState,
    pub generation: u64,
    pub uptime_secs: u64,
    pub version: String,
    pub last_heartbeat_ms: u64,
    pub snapshot_pin_ttl_secs: u64,
    pub disk: DiskGcStats,
    pub memory: ElasticMemoryStats,
    pub replication: Option<ReplicationStatus>,
    #[serde(default)]
    pub devices: Vec<Device>,
}

fn map_devices(raw: Vec<DeviceTelemetry>) -> Vec<Device> {
    raw.into_iter()
        .take(32)
        .map(|d| Device {
            path: d.path,
            error: d.error,
            id: d.id,
            uuid: d.uuid,
            kind: d.kind,
            state: d.state,
            capacity_bytes: d.capacity_bytes,
            observed_capacity_bytes: d.observed_capacity_bytes,
            committed_bytes: d.committed_bytes,
            pending_bytes: d.pending_bytes,
            logical_sector_bytes: d.logical_sector_bytes,
            physical_sector_bytes: d.physical_sector_bytes,
        })
        .collect()
}

pub struct ClusterProvider {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    performance: Mutex<Option<PerformanceWindow>>,
    analysis: Mutex<Option<CapacityAnalysis>>,
    usage: Option<Arc<dyn StorageUsageProvider>>,
    usage_cache: Mutex<Option<(Instant, StorageUsageReport)>>,
    started: Instant,
    started_at_ms: u64,
    allow_direct_admin: bool,
}

impl ClusterProvider {
    pub fn new(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        allow_direct_admin: bool,
    ) -> Self {
        Self {
            pool,
            controller,
            performance: Mutex::new(None),
            analysis: Mutex::new(None),
            usage: None,
            usage_cache: Mutex::new(None),
            started: Instant::now(),
            started_at_ms: now_ms(),
            allow_direct_admin,
        }
    }

    pub fn with_usage(mut self, usage: Arc<dyn StorageUsageProvider>) -> Self {
        self.usage = Some(usage);
        self
    }

    fn cached_usage(&self) -> Option<StorageUsageReport> {
        let provider = self.usage.as_ref()?;
        {
            let guard = self.usage_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, report)) = guard.as_ref()
                && at.elapsed() < USAGE_CACHE_TTL
            {
                return Some(report.clone());
            }
        }
        let report = provider.collect_usage(&UsageScope::all()).ok()?;
        *self.usage_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), report.clone()));
        Some(report)
    }

    pub fn cluster_view(&self) -> Result<ClusterView> {
        let now = now_ms();
        if let Some(controller) = &self.controller {
            let snap = controller.cluster_snapshot()?;
            let join_tokens = controller.list_join_tokens().unwrap_or_default();
            let mut agents = Vec::with_capacity(snap.agents.len());
            let mut by_replica: BTreeMap<ReplicaId, (AgentCardView, bool)> = BTreeMap::new();
            for rec in snap.agents {
                let live = self
                    .pool
                    .agent_client_for(&rec.node_id)
                    .ok()
                    .and_then(|c| c.telemetry().ok());
                let reachable = live.is_some();
                let card = if let Some(telemetry) = live {
                    let s = telemetry.status;
                    AgentCardView {
                        replica_id: rec.replica_id.to_hex(),
                        group_id: s.group_id.map(|g| g.to_hex()),
                        node_id: s.node_id,
                        pool_id: s.pool_id,
                        rack: s.rack,
                        rpc_addr: s.rpc_addr,
                        metrics_addr: s.metrics_addr,
                        role: format!("{:?}", rec.role).to_ascii_lowercase(),
                        node_state: rec.node_state,
                        generation: s.generation,
                        uptime_secs: s.uptime_secs,
                        version: s.version,
                        last_heartbeat_ms: rec.last_heartbeat_ms,
                        snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
                        disk: s.disk,
                        memory: s.memory,
                        replication: s.replication,
                        devices: map_devices(telemetry.devices),
                    }
                } else if let Some(s) = rec.last_status {
                    AgentCardView {
                        replica_id: rec.replica_id.to_hex(),
                        group_id: s.group_id.map(|g| g.to_hex()),
                        node_id: s.node_id,
                        pool_id: s.pool_id,
                        rack: s.rack,
                        rpc_addr: s.rpc_addr,
                        metrics_addr: s.metrics_addr,
                        role: format!("{:?}", rec.role).to_ascii_lowercase(),
                        node_state: rec.node_state,
                        generation: s.generation,
                        uptime_secs: s.uptime_secs,
                        version: s.version,
                        last_heartbeat_ms: rec.last_heartbeat_ms,
                        snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
                        disk: s.disk,
                        memory: s.memory,
                        replication: s.replication,
                        devices: Vec::new(),
                    }
                } else {
                    AgentCardView {
                        replica_id: rec.replica_id.to_hex(),
                        group_id: None,
                        node_id: rec.node_id,
                        pool_id: rec.pool_id,
                        rack: rec.rack,
                        rpc_addr: rec.rpc_addr,
                        metrics_addr: rec.metrics_addr,
                        role: format!("{:?}", rec.role).to_ascii_lowercase(),
                        node_state: rec.node_state,
                        generation: 0,
                        uptime_secs: 0,
                        version: String::new(),
                        last_heartbeat_ms: rec.last_heartbeat_ms,
                        snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
                        disk: DiskGcStats::default(),
                        memory: ElasticMemoryStats::default(),
                        replication: None,
                        devices: Vec::new(),
                    }
                };
                by_replica.insert(rec.replica_id, (card.clone(), reachable));
                agents.push(card);
            }

            let mut replica_groups = Vec::with_capacity(snap.replica_groups.len());
            for g in snap.replica_groups {
                let leader_committed = by_replica
                    .get(&g.leader_replica)
                    .and_then(|(card, _)| card.replication.as_ref().map(|r| r.committed_order))
                    .unwrap_or(0);
                let leader_node_id = by_replica
                    .get(&g.leader_replica)
                    .map(|(card, _)| card.node_id.clone());
                let mut members = Vec::with_capacity(g.members.len());
                for member_id in &g.members {
                    if let Some((card, live_ok)) = by_replica.get(member_id) {
                        let repl = card.replication.as_ref();
                        let committed = repl.map_or(0, |r| r.committed_order);
                        let applied = repl.map_or(0, |r| r.applied_order);
                        let term = repl.map_or(g.term.0, |r| r.term.0);
                        let lag = leader_committed.max(committed).saturating_sub(applied);
                        members.push(ReplicaMemberView {
                            replica_id: member_id.to_hex(),
                            node_id: card.node_id.clone(),
                            role: if *member_id == g.leader_replica {
                                "primary".to_owned()
                            } else {
                                "follower".to_owned()
                            },
                            node_state: card.node_state,
                            reachable: *live_ok
                                && !matches!(
                                    card.node_state,
                                    NodeState::Fenced | NodeState::Maintenance
                                ),
                            term,
                            committed_order: committed,
                            applied_order: applied,
                            lag,
                        });
                    } else {
                        members.push(ReplicaMemberView {
                            replica_id: member_id.to_hex(),
                            node_id: member_id.to_hex(),
                            role: if *member_id == g.leader_replica {
                                "primary".to_owned()
                            } else {
                                "follower".to_owned()
                            },
                            node_state: NodeState::Fenced,
                            reachable: false,
                            term: g.term.0,
                            committed_order: 0,
                            applied_order: 0,
                            lag: leader_committed,
                        });
                    }
                }
                replica_groups.push(ReplicaGroupView {
                    group_id: g.group_id.to_hex(),
                    leader_replica: g.leader_replica.to_hex(),
                    leader_node_id,
                    term: g.term.0,
                    quorum_size: quorum_size(g.members.len()),
                    members,
                    erasure: g.erasure.map(|e| format!("{e:?}")),
                    last_promotion_ms: g.last_promotion_ms,
                    sub_quorum_fail_closed: g.sub_quorum_fail_closed,
                });
            }

            let metrics_addrs: Vec<String> = agents
                .iter()
                .filter_map(|a| a.metrics_addr.clone())
                .collect();
            let group_leaders: BTreeMap<String, String> = replica_groups
                .iter()
                .filter_map(|g| {
                    g.leader_node_id
                        .as_ref()
                        .map(|n| (g.group_id.clone(), n.clone()))
                })
                .collect();
            let (tables, table_telemetry) = collect_table_observability(
                &self.pool,
                Some(controller),
                &metrics_addrs,
                &group_leaders,
            );

            return Ok(ClusterView {
                mode: "cluster".to_owned(),
                cluster_id: snap.cluster_id,
                revision: snap.revision,
                term: snap.term.0,
                committed_order: snap.committed_order,
                applied_order: snap.applied_order,
                leader_addr: snap.leader_addr,
                quorum_size: snap.quorum_size,
                ca_sha256_pin: encode_hex(&snap.ca_sha256_pin),
                active_join_tokens: snap.active_join_tokens,
                issued_certs_count: snap.issued_certs_count,
                audit_head_seq: snap.audit_head_seq,
                audit_head_hash: encode_hex(&snap.audit_head_hash),
                captured_at_ms: snap.captured_at_ms,
                controllers: snap.controllers,
                replica_groups,
                join_tokens,
                agents,
                tables,
                table_telemetry,
            });
        }

        // Direct single-agent mode (no controller).
        let telemetry = self.pool.agent_client()?.telemetry()?;
        let s = telemetry.status;
        let replica_groups = s
            .replication
            .as_ref()
            .map(|r| {
                let mut members = vec![ReplicaMemberView {
                    replica_id: r.replica.to_hex(),
                    node_id: s.node_id.clone(),
                    role: format!("{:?}", r.role).to_ascii_lowercase(),
                    node_state: s.node_state,
                    reachable: !r.fenced,
                    term: r.term.0,
                    committed_order: r.committed_order,
                    applied_order: r.applied_order,
                    lag: r.committed_order.saturating_sub(r.applied_order),
                }];
                for p in &r.peers {
                    members.push(ReplicaMemberView {
                        replica_id: p.replica.to_hex(),
                        node_id: p.node.clone(),
                        role: "follower".to_owned(),
                        node_state: if p.reachable {
                            NodeState::Active
                        } else {
                            NodeState::Fenced
                        },
                        reachable: p.reachable,
                        term: r.term.0,
                        committed_order: r.committed_order,
                        applied_order: p.durable_order,
                        lag: r.committed_order.saturating_sub(p.durable_order),
                    });
                }
                let q = quorum_size(members.len());
                let reachable_cnt = members.iter().filter(|m| m.reachable).count();
                vec![ReplicaGroupView {
                    group_id: r.group.to_hex(),
                    leader_replica: r.replica.to_hex(),
                    leader_node_id: Some(s.node_id.clone()),
                    term: r.term.0,
                    quorum_size: q,
                    members,
                    erasure: None,
                    last_promotion_ms: 0,
                    sub_quorum_fail_closed: reachable_cnt < q,
                }]
            })
            .unwrap_or_default();
        let direct_metrics: Vec<String> = s.metrics_addr.clone().into_iter().collect();
        let (tables, table_telemetry) =
            collect_table_observability(&self.pool, None, &direct_metrics, &BTreeMap::new());
        Ok(ClusterView {
            mode: "direct".to_owned(),
            cluster_id: "direct-agent".to_owned(),
            revision: 0,
            term: s.last_term.0,
            committed_order: s.committed_order,
            applied_order: s.applied_order,
            leader_addr: s.rpc_addr.clone(),
            quorum_size: 1,
            ca_sha256_pin: String::new(),
            active_join_tokens: 0,
            issued_certs_count: 0,
            audit_head_seq: 0,
            audit_head_hash: String::new(),
            captured_at_ms: now,
            controllers: Vec::new(),
            replica_groups,
            join_tokens: Vec::new(),
            agents: vec![AgentCardView {
                replica_id: s.replica_id.to_hex(),
                group_id: s.group_id.map(|g| g.to_hex()),
                node_id: s.node_id,
                pool_id: s.pool_id,
                rack: s.rack,
                rpc_addr: s.rpc_addr,
                metrics_addr: s.metrics_addr,
                role: format!("{:?}", s.role).to_ascii_lowercase(),
                node_state: s.node_state,
                generation: s.generation,
                uptime_secs: s.uptime_secs,
                version: s.version,
                last_heartbeat_ms: now,
                snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
                disk: s.disk,
                memory: s.memory,
                replication: s.replication,
                devices: map_devices(telemetry.devices),
            }],
            tables,
            table_telemetry,
        })
    }

    fn map_snapshot(&self, telemetry: AgentTelemetry) -> Result<Snapshot> {
        let s = telemetry.status;
        let state = match s.node_state {
            NodeState::Fenced => "fenced",
            NodeState::Draining => "draining",
            NodeState::Maintenance => "maintenance",
            NodeState::Cordoned => "cordoned",
            NodeState::Degraded => "degraded",
            NodeState::Active => "ready",
        };
        let devices = map_devices(telemetry.devices);

        let mut services = Vec::new();
        services.push(Service {
            name: format!("Agent ({})", s.node_id),
            state: if s.node_state == NodeState::Active {
                "listening".to_owned()
            } else {
                s.node_state.as_str().to_owned()
            },
            endpoint: Some(s.rpc_addr.clone()),
            detail: format!(
                "Pool {} · gen {}",
                &s.pool_id[..s.pool_id.len().min(12)],
                s.generation
            ),
        });
        let mut sub_quorum_groups = 0usize;
        if let Some(controller) = &self.controller {
            match controller.cluster_snapshot() {
                Ok(cluster) => {
                    sub_quorum_groups = cluster
                        .replica_groups
                        .iter()
                        .filter(|g| g.sub_quorum_fail_closed)
                        .count();
                    services.push(Service {
                        name: "Controller quorum".to_owned(),
                        state: "ready".to_owned(),
                        endpoint: Some(cluster.leader_addr),
                        detail: format!(
                            "T{} · R{} · {}/{} agents",
                            cluster.term.0,
                            cluster.revision,
                            cluster.agents.len(),
                            cluster.quorum_size
                        ),
                    });
                }
                Err(_) => {
                    services.push(Service {
                        name: "Controller quorum".to_owned(),
                        state: "unreachable".to_owned(),
                        endpoint: None,
                        detail: "Control outage (data plane continues)".to_owned(),
                    });
                }
            }
        }
        services.truncate(8);

        let mut notices = Vec::new();
        if sub_quorum_groups > 0 {
            notices.push(Notice {
                level: "critical".to_owned(),
                title: "Sub-quorum fail-closed".to_owned(),
                detail: format!(
                    "{sub_quorum_groups} Tier 1 group(s) below quorum; auto-failover blocked."
                ),
            });
        }
        if s.node_state == NodeState::Fenced {
            notices.push(Notice {
                level: "critical".to_owned(),
                title: "Write fenced".to_owned(),
                detail: "Agent storage is fenced; recovery required.".to_owned(),
            });
        }
        if s.disk.oldest_pinned_snapshot_age_secs >= DEFAULT_SNAPSHOT_PIN_TTL_SECS {
            notices.push(Notice {
                level: "critical".to_owned(),
                title: "Snapshot pin TTL exceeded".to_owned(),
                detail: format!(
                    "Oldest pinned snapshot is {}s old (TTL {}s); segment reclamation blocked.",
                    s.disk.oldest_pinned_snapshot_age_secs, DEFAULT_SNAPSHOT_PIN_TTL_SECS
                ),
            });
        } else if s.disk.oldest_pinned_snapshot_age_secs >= DEFAULT_SNAPSHOT_PIN_TTL_SECS * 2 / 3 {
            notices.push(Notice {
                level: "warning".to_owned(),
                title: "Snapshot pin TTL approaching".to_owned(),
                detail: format!(
                    "Oldest pinned snapshot is {}s old (TTL {}s).",
                    s.disk.oldest_pinned_snapshot_age_secs, DEFAULT_SNAPSHOT_PIN_TTL_SECS
                ),
            });
        }
        if s.disk.append_only {
            notices.push(Notice {
                level: "info".to_owned(),
                title: "Append-only".to_owned(),
                detail: "Physical reclamation unavailable.".to_owned(),
            });
        }
        if s.memory.budget_bytes > 0
            && s.memory.used_bytes as f64 > s.memory.budget_bytes as f64 * 0.9
        {
            notices.push(Notice {
                level: "warning".to_owned(),
                title: "Memory pressure".to_owned(),
                detail: "More than 90% of agent accounting budget is in use.".to_owned(),
            });
        }
        notices.truncate(8);

        let performance = {
            let mut guard = self
                .performance
                .lock()
                .map_err(|_| Error::ResourceExhausted("performance window unavailable".into()))?;
            match guard.as_mut() {
                Some(window) => window.sample(telemetry.io),
                None => {
                    let mut window = PerformanceWindow::new(telemetry.io);
                    let sample = window.sample(telemetry.io);
                    *guard = Some(window);
                    sample
                }
            }
        };

        let mut management = vec!["analyze".to_owned(), "plan_placement".to_owned()];
        if self.controller.is_some() || self.allow_direct_admin {
            management.extend([
                "grow".to_owned(),
                "join".to_owned(),
                "drain".to_owned(),
                "replace".to_owned(),
                "remove".to_owned(),
            ]);
        }
        management.truncate(8);

        let (storage_usage, storage_usage_summary) = match self.cached_usage() {
            Some(mut report) => {
                if report.spaces.len() > MAX_USAGE_SPACES {
                    report.spaces.truncate(MAX_USAGE_SPACES);
                    report.summary.truncated = true;
                }
                while !report.spaces.is_empty()
                    && serde_json::to_vec(&report.spaces)
                        .map(|b| b.len())
                        .unwrap_or(usize::MAX)
                        > MAX_SNAPSHOT_USAGE_BYTES
                {
                    report.spaces.pop();
                    report.summary.truncated = true;
                }
                (report.spaces, Some(report.summary))
            }
            None => (Vec::new(), None),
        };

        let snapshot = Snapshot {
            source: if self.controller.is_some() {
                "cluster".to_owned()
            } else {
                "agent".to_owned()
            },
            captured_at_ms: now_ms(),
            runtime: Runtime {
                started_at_ms: self.started_at_ms,
                name: format!("Gamja ({})", s.node_id),
                version: s.version,
                uptime_seconds: self.started.elapsed().as_secs().max(s.uptime_secs),
                state: state.to_owned(),
                transactions: s.activity.transactions,
                read_views: s.activity.read_views,
                write_waiters: s.activity.write_waiters,
            },
            volume: Volume {
                id: s.pool_id,
                generation: s.generation,
                capacity_bytes: s.disk.capacity_bytes,
                committed_bytes: s.disk.committed_bytes,
                append_only: s.disk.append_only,
                buffered_io: false,
            },
            memory: Memory {
                accounted_bytes: s.memory.used_bytes,
                cache_bytes: s.memory.cache_bytes,
                budget_bytes: s.memory.budget_bytes,
                rss_bytes: s.memory.rss_bytes,
                idle_target_bytes: 30_000_000,
            },
            performance,
            devices,
            services,
            jobs: Vec::new(),
            notices,
            history: Vec::new(),
            history_hour: Vec::new(),
            history_six_hours: Vec::new(),
            analysis: self
                .analysis
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            management,
            candidates: Vec::new(),
            candidate_states: Vec::new(),
            unapproved_devices: Vec::new(),
            storage_usage,
            storage_usage_summary,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

impl Provider for ClusterProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let telemetry = self.pool.agent_client()?.telemetry()?;
        self.map_snapshot(telemetry)
    }

    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let plan = placement::plan_bytes(bytes)?;
        serde_json::to_vec_pretty(&plan).map_err(|e| Error::Backend(Box::new(e)))
    }

    fn execute(&self, command: Command, _cancelled: &AtomicBool) -> Result<Outcome> {
        let client = self.pool.agent_client()?;
        match command {
            Command::Analyze => {
                let dto = client.analyze_capacity()?;
                let analysis = CapacityAnalysis {
                    allocated_extent_bytes: dto.allocated_extent_bytes,
                    reusable_extent_bytes: dto.reusable_extent_bytes,
                    unallocated_extent_bytes: dto.unallocated_extent_bytes,
                    reserved_bytes: dto.reserved_bytes,
                    captured_at_ms: dto.captured_at_ms,
                    generation: dto.generation,
                    unique_logical_bytes: dto.unique_logical_bytes,
                    stored_payload_bytes: dto.stored_payload_bytes,
                    manifest_references: dto.manifest_references,
                    unique_chunks: dto.unique_chunks,
                    referenced_logical_bytes: dto.referenced_logical_bytes,
                    metadata_record_bytes: dto.metadata_record_bytes,
                };
                *self.analysis.lock().unwrap_or_else(|e| e.into_inner()) = Some(analysis.clone());
                Ok(Outcome {
                    detail: format!("Capacity analyzed at generation {}", analysis.generation),
                    analysis: Some(analysis),
                    submitted: false,
                })
            }
            Command::Grow { device, capacity } => {
                let res = client.device_op(DeviceOpRequest::Grow {
                    device,
                    capacity_bytes: capacity,
                })?;
                Ok(Outcome {
                    detail: res.detail,
                    analysis: None,
                    submitted: res.submitted,
                })
            }
            Command::Join {
                candidate,
                capacity,
            } => {
                let res = client.device_op(DeviceOpRequest::Join {
                    candidate,
                    capacity_bytes: capacity,
                })?;
                Ok(Outcome {
                    detail: res.detail,
                    analysis: None,
                    submitted: res.submitted,
                })
            }
            Command::Drain => {
                let res = client.device_op(DeviceOpRequest::Drain { timeout_ms: None })?;
                Ok(Outcome {
                    detail: res.detail,
                    analysis: None,
                    submitted: res.submitted,
                })
            }
            Command::Replace {
                device,
                candidate,
                capacity,
            } => {
                let res = client.device_op(DeviceOpRequest::Replace {
                    device,
                    candidate,
                    capacity_bytes: capacity,
                })?;
                Ok(Outcome {
                    detail: res.detail,
                    analysis: None,
                    submitted: res.submitted,
                })
            }
            Command::Remove { device } => {
                let res = client.device_op(DeviceOpRequest::Remove { device })?;
                Ok(Outcome {
                    detail: res.detail,
                    analysis: None,
                    submitted: res.submitted,
                })
            }
            Command::Handoff | Command::Restart => Err(Error::InvalidArgument(
                "use guarded cluster admin ops for rolling restart or handoff",
            )),
        }
    }
}
