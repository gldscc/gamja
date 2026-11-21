//! Fast, bounded snapshots only. Providers must never scan chunk indexes or object manifests.
mod performance;
use crate::model::*;
use ::model::Result;
use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub trait Provider: Send + Sync + 'static {
    fn snapshot(&self) -> Result<Snapshot>;
    fn preview_placement(&self, _bytes: &[u8]) -> Result<Vec<u8>> {
        Err(::model::Error::NotFound)
    }
    fn execute(
        &self,
        _command: crate::management::Command,
        _cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<crate::management::Outcome> {
        Err(::model::Error::NotFound)
    }
}

pub struct NativeProvider {
    store: Arc<volume::Store>,
    performance: Mutex<performance::Window>,
    started: Instant,
    started_at_ms: u64,
    services: RwLock<Vec<Service>>,
    manager: RwLock<Option<Arc<dyn crate::management::Manager>>>,
    analysis: Mutex<Option<CapacityAnalysis>>,
}
impl NativeProvider {
    pub fn new(store: Arc<volume::Store>, services: Vec<Service>) -> Result<Self> {
        if services.len() > 8 {
            return Err(::model::Error::InvalidArgument(
                "dashboard accepts at most8 services",
            ));
        }
        Ok(Self {
            performance: Mutex::new(performance::Window::new(store.telemetry())),
            store,
            started: Instant::now(),
            started_at_ms: now_ms(),
            services: RwLock::new(services),
            manager: RwLock::new(None),
            analysis: Mutex::new(None),
        })
    }
    pub fn set_services(&self, services: Vec<Service>) -> Result<()> {
        if services.len() > 8
            || services.iter().any(|s| {
                s.name.len() > 128
                    || s.state.len() > 64
                    || s.detail.len() > 1024
                    || s.endpoint.as_ref().is_some_and(|e| e.len() > 2048)
            })
        {
            return Err(::model::Error::InvalidArgument(
                "invalid dashboard services",
            ));
        }
        *self.services.write().map_err(|_| {
            ::model::Error::ResourceExhausted("dashboard services unavailable".into())
        })? = services;
        Ok(())
    }
    pub fn set_manager(&self, manager: Arc<dyn crate::management::Manager>) {
        *self.manager.write().unwrap_or_else(|e| e.into_inner()) = Some(manager);
    }
}
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
impl Provider for NativeProvider {
    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let manager = self
            .manager
            .read()
            .unwrap()
            .clone()
            .ok_or(::model::Error::NotFound)?;
        manager.preview_placement(bytes)
    }
    fn execute(
        &self,
        command: crate::management::Command,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<crate::management::Outcome> {
        let manager = self
            .manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(::model::Error::NotFound)?;
        let outcome = manager.execute(command, cancelled)?;
        if let Some(analysis) = &outcome.analysis {
            *self.analysis.lock().unwrap_or_else(|e| e.into_inner()) = Some(analysis.clone());
        }
        Ok(outcome)
    }
    fn snapshot(&self) -> Result<Snapshot> {
        let stats = self.store.probe_stats()?;
        let budget = self.store.budget_stats();
        let activity = self.store.activity();
        let state = if self.store.is_fenced() || stats.fenced {
            "fenced"
        } else if activity.draining {
            "draining"
        } else {
            "ready"
        };
        let mut capacity = 0u64;
        let mut committed = 0u64;
        let mut devices = Vec::with_capacity(stats.devices.len());
        for d in stats.devices {
            capacity = capacity.saturating_add(d.capacity);
            committed = committed.saturating_add(d.committed_tail.min(d.capacity));
            devices.push(Device {
                path: Some(d.path.to_string_lossy().into_owned()),
                error: d.probe_error,
                id: d.id,
                uuid: hex(&d.uuid),
                kind: if d.image { "image" } else { "block" }.into(),
                state: if d.observed_capacity == 0 {
                    "unreachable"
                } else if d.observed_capacity < d.capacity {
                    "shrunk"
                } else if d.observed_capacity > d.capacity {
                    "growth_detected"
                } else {
                    "ready"
                }
                .into(),
                capacity_bytes: d.capacity,
                observed_capacity_bytes: d.observed_capacity,
                committed_bytes: d.committed_tail,
                pending_bytes: d.append_tail.saturating_sub(d.committed_tail),
                logical_sector_bytes: d.logical_sector,
                physical_sector_bytes: d.physical_sector,
            });
        }
        let mut notices = Vec::new();
        if stats.append_only {
            notices.push(Notice {
                level: "info".into(),
                title: "Append-only".into(),
                detail: "Physical reclamation unavailable.".into(),
            });
        }
        if state == "fenced" {
            notices.insert(
                0,
                Notice {
                    level: "critical".into(),
                    title: "Write fenced".into(),
                    detail: "Recovery required.".into(),
                },
            );
        }
        let mut services = self
            .services
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if devices
            .iter()
            .any(|d| d.state == "shrunk" || d.state == "unreachable")
        {
            notices.push(Notice {
                level: "critical".into(),
                title: "Device geometry unavailable or reduced".into(),
                detail: "Inspect Volumes before continuing writes.".into(),
            });
        }
        for service in &mut services {
            service.state = if state != "ready" {
                state.to_string()
            } else if listening(service.endpoint.as_deref()) {
                "listening".into()
            } else {
                "unreachable".into()
            };
            service.detail = "TCP listener probe".into();
        }
        if services.iter().any(|s| s.state == "unreachable") {
            notices.push(Notice {
                level: "critical".into(),
                title: "Listener unreachable".into(),
                detail: "Check Services.".into(),
            });
        }
        if activity.draining {
            notices.push(Notice {
                level: "warning".into(),
                title: "Draining".into(),
                detail: format!(
                    "{} writers, {} read views",
                    activity.transactions, activity.read_views
                ),
            });
        }
        if budget.used_bytes as f64 > self.store.limits().memory_bytes as f64 * 0.9 {
            notices.push(Notice {
                level: "warning".into(),
                title: "Memory pressure".into(),
                detail: "More than 90% of the accounting budget is in use.".into(),
            });
        }
        if devices.iter().any(|d| d.state == "growth_detected") {
            notices.push(Notice {
                level: "warning".into(),
                title: "Device growth detected".into(),
                detail: "Adopt the expanded geometry in Volumes.".into(),
            });
        }
        notices.sort_by_key(|n| match n.level.as_str() {
            "critical" => 0,
            "warning" => 1,
            _ => 2,
        });
        let manager = self
            .manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let candidate_states = manager
            .as_ref()
            .map_or_else(Vec::new, |m| m.candidate_states(stats.id, &devices));
        let unapproved_devices = manager
            .as_ref()
            .map_or_else(Vec::new, |m| m.unapproved_devices(&devices));
        let snapshot = Snapshot {
            source: "native".into(),
            captured_at_ms: now_ms(),
            runtime: Runtime {
                started_at_ms: self.started_at_ms,
                name: "Gamja".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                uptime_seconds: self.started.elapsed().as_secs(),
                state: state.into(),
                transactions: activity.transactions,
                read_views: activity.read_views,
                write_waiters: activity.write_waiters,
            },
            volume: Volume {
                id: hex(&stats.id),
                generation: stats.generation,
                capacity_bytes: capacity,
                committed_bytes: committed,
                append_only: stats.append_only,
                buffered_io: stats.buffered_io,
            },
            memory: Memory {
                accounted_bytes: budget.used_bytes as u64,
                cache_bytes: budget.cache_bytes as u64,
                budget_bytes: self.store.limits().memory_bytes as u64,
                rss_bytes: rss(),
                idle_target_bytes: 30_000_000,
            },
            performance: self
                .performance
                .lock()
                .map_err(|_| {
                    ::model::Error::ResourceExhausted("performance window unavailable".into())
                })?
                .sample(self.store.telemetry()),
            devices,
            services,
            jobs: manager.as_ref().map_or_else(Vec::new, |m| m.history()),
            notices,
            history: Vec::new(),
            history_hour: Vec::new(),
            history_six_hours: Vec::new(),
            analysis: self
                .analysis
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            management: manager.as_ref().map_or_else(Vec::new, |m| m.capabilities()),
            candidates: manager.as_ref().map_or_else(Vec::new, |m| m.candidates()),
            candidate_states,
            unapproved_devices,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}
fn listening(endpoint: Option<&str>) -> bool {
    let Some(mut address) = endpoint.and_then(|s| s.parse::<std::net::SocketAddr>().ok()) else {
        return false;
    };
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(100)).is_ok()
}
#[cfg(target_os = "linux")]
fn rss() -> Option<u64> {
    use std::io::Read;
    let mut value = String::new();
    std::fs::File::open("/proc/self/status")
        .ok()?
        .take(16 * 1024)
        .read_to_string(&mut value)
        .ok()?;
    let line = value.lines().find(|line| line.starts_with("VmRSS:"))?;
    let mut parts = line.split_whitespace();
    parts.next()?;
    let kib = parts.next()?.parse::<u64>().ok()?;
    if parts.next()? != "kB" {
        return None;
    }
    kib.checked_mul(1024)
}
#[cfg(not(target_os = "linux"))]
fn rss() -> Option<u64> {
    None
}
