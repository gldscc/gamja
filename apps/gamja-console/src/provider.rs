//! Stateless `ClusterProvider` implementing `dashboard::provider::Provider` over
//! `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()` (zero local storage state).

use crate::encode_hex;
use contracts::{
    agent::{
        AgentAdmin, AgentTelemetry, DeviceOpRequest, DiskGcStats, ElasticMemoryStats, NodeState,
    },
    controller::ControllerPeerStatus,
    replication::ReplicationStatus,
};
use dashboard::{
    management::{Command, Outcome},
    model::*,
    provider::{PerformanceWindow, Provider, now_ms},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Mutex, atomic::AtomicBool},
    time::Instant,
};
use transport::{AgentPool, ControllerClient};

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
    pub agents: Vec<AgentCardView>,
}

/// Per-agent observability card combining Disk/GC, S3-FIFO/Elastic memory, and Replication/EC metrics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentCardView {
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
    pub disk: DiskGcStats,
    pub memory: ElasticMemoryStats,
    pub replication: Option<ReplicationStatus>,
}

pub struct ClusterProvider {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    performance: Mutex<Option<PerformanceWindow>>,
    analysis: Mutex<Option<CapacityAnalysis>>,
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
            started: Instant::now(),
            started_at_ms: now_ms(),
            allow_direct_admin,
        }
    }

    pub fn cluster_view(&self) -> Result<ClusterView> {
        let now = now_ms();
        if let Some(controller) = &self.controller {
            let snap = controller.cluster_snapshot()?;
            let mut agents = Vec::with_capacity(snap.agents.len());
            for rec in snap.agents {
                let live = self
                    .pool
                    .agent_client_for(&rec.node_id)
                    .ok()
                    .and_then(|c| c.telemetry().ok());
                if let Some(telemetry) = live {
                    let s = telemetry.status;
                    agents.push(AgentCardView {
                        node_id: s.node_id,
                        pool_id: s.pool_id,
                        rack: s.rack,
                        rpc_addr: s.rpc_addr,
                        metrics_addr: s.metrics_addr,
                        role: format!("{:?}", s.role).to_ascii_lowercase(),
                        node_state: rec.node_state,
                        generation: s.generation,
                        uptime_secs: s.uptime_secs,
                        version: s.version,
                        last_heartbeat_ms: rec.last_heartbeat_ms,
                        disk: s.disk,
                        memory: s.memory,
                        replication: s.replication,
                    });
                } else if let Some(s) = rec.last_status {
                    agents.push(AgentCardView {
                        node_id: s.node_id,
                        pool_id: s.pool_id,
                        rack: s.rack,
                        rpc_addr: s.rpc_addr,
                        metrics_addr: s.metrics_addr,
                        role: format!("{:?}", s.role).to_ascii_lowercase(),
                        node_state: rec.node_state,
                        generation: s.generation,
                        uptime_secs: s.uptime_secs,
                        version: s.version,
                        last_heartbeat_ms: rec.last_heartbeat_ms,
                        disk: s.disk,
                        memory: s.memory,
                        replication: s.replication,
                    });
                } else {
                    agents.push(AgentCardView {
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
                        disk: DiskGcStats::default(),
                        memory: ElasticMemoryStats::default(),
                        replication: None,
                    });
                }
            }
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
                agents,
            });
        }

        // Direct single-agent mode (no controller).
        let telemetry = self.pool.agent_client()?.telemetry()?;
        let s = telemetry.status;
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
            agents: vec![AgentCardView {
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
                disk: s.disk,
                memory: s.memory,
                replication: s.replication,
            }],
        })
    }

    fn map_snapshot(&self, telemetry: AgentTelemetry) -> Result<Snapshot> {
        let s = telemetry.status;
        let state = match s.node_state {
            NodeState::Fenced => "fenced",
            NodeState::Draining => "draining",
            NodeState::Maintenance => "maintenance",
            NodeState::Cordoned => "cordoned",
            NodeState::Active => "ready",
        };
        let mut devices = Vec::with_capacity(telemetry.devices.len().min(32));
        for d in telemetry.devices.into_iter().take(32) {
            devices.push(Device {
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
            });
        }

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
        if let Some(controller) = &self.controller {
            match controller.cluster_snapshot() {
                Ok(cluster) => {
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
        if s.node_state == NodeState::Fenced {
            notices.push(Notice {
                level: "critical".to_owned(),
                title: "Write fenced".to_owned(),
                detail: "Agent storage is fenced; recovery required.".to_owned(),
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
