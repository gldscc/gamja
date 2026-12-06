//! Durable state persistence, outbox cursor tracking, and fenced multi-replica lease for Autopilot.

use crate::{audit::AuditEntry, decision::DecisionPrescription, policy::HumanApprovalCard};
use model::{
    Error, Result,
    fs::{atomic_write, ensure_dir, read_bounded},
    time::now_ms,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// Default TTL for the multi-replica active Autopilot lease (`15s`).
pub const DEFAULT_REPLICA_LEASE_TTL_MS: u64 = 15_000;

const MAX_STATE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SMALL_FILE_BYTES: usize = 64 * 1024;
const LEASE_FILE_NAME: &str = "replica_lease.json";
const LEASE_LOCK_NAME: &str = "replica_lease.lock";
const CURSOR_FILE_NAME: &str = "outbox_cursor.json";
const ENGINE_STATE_FILE_NAME: &str = "engine_state.json";

/// Durable snapshot of [`crate::AutopilotEngine`] approval cards, prescriptions, and audit chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedEngineState {
    pub cards: Vec<HumanApprovalCard>,
    pub next_card_seq: u64,
    #[serde(default)]
    pub prescriptions: Vec<DecisionPrescription>,
    #[serde(default)]
    pub audit_entries: Vec<AuditEntry>,
}

/// Outcome of attempting to acquire or renew the active Autopilot replica lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseAcquireOutcome {
    Leader { fence_epoch: u64 },
    Standby { holder_id: String, fence_epoch: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReplicaLeaseRecord {
    holder_id: String,
    fence_epoch: u64,
    acquired_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OutboxCursorRecord {
    last_seq: u64,
    fence_epoch: u64,
    updated_at_ms: u64,
}

/// Hexagonal durability and fencing port consumed by [`crate::AutopilotEngine`].
pub trait AutopilotDurabilityPort: Send + Sync {
    fn load_engine_state(&self) -> std::result::Result<Option<PersistedEngineState>, String>;
    fn save_engine_state(&self, state: &PersistedEngineState) -> std::result::Result<(), String>;
    fn verify_replica_fence(&self) -> std::result::Result<(), String>;
}

/// Crash-safe file-backed durability store and fenced multi-replica lease coordinator.
pub struct FileAutopilotStore {
    state_dir: PathBuf,
    holder_id: String,
    lease_ttl_ms: u64,
    held_epoch: AtomicU64,
}

impl FileAutopilotStore {
    /// Open or initialize durable storage under `state_dir` for replica `holder_id`.
    pub fn open(
        state_dir: impl AsRef<Path>,
        holder_id: impl Into<String>,
        lease_ttl_ms: u64,
    ) -> Result<Self> {
        let dir = state_dir.as_ref().to_path_buf();
        let holder = holder_id.into();
        if holder.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "autopilot replica holder_id must not be empty".into(),
            ));
        }
        if lease_ttl_ms < 50 {
            return Err(Error::InvalidArgument(
                "autopilot replica lease_ttl_ms must be >= 50".into(),
            ));
        }
        ensure_dir(&dir, "autopilot state_dir must be a directory")?;
        Ok(Self {
            state_dir: dir,
            holder_id: holder,
            lease_ttl_ms,
            held_epoch: AtomicU64::new(0),
        })
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn held_epoch(&self) -> Option<u64> {
        let epoch = self.held_epoch.load(Ordering::Acquire);
        (epoch > 0).then_some(epoch)
    }

    fn lock_file(&self) -> std::result::Result<File, String> {
        let path = self.state_dir.join(LEASE_LOCK_NAME);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("failed to open autopilot lease lock: {e}"))?;
        file.lock()
            .map_err(|e| format!("failed to lock autopilot lease lock: {e}"))?;
        Ok(file)
    }

    fn read_lease_locked(&self) -> std::result::Result<Option<ReplicaLeaseRecord>, String> {
        let path = self.state_dir.join(LEASE_FILE_NAME);
        match read_bounded(&path, MAX_SMALL_FILE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("corrupt autopilot lease record: {e}")),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("failed to read autopilot lease record: {err}")),
        }
    }

    fn write_lease_locked(&self, record: &ReplicaLeaseRecord) -> std::result::Result<(), String> {
        let bytes = serde_json::to_vec(record)
            .map_err(|e| format!("failed to encode autopilot lease record: {e}"))?;
        atomic_write(&self.state_dir.join(LEASE_FILE_NAME), &bytes, Some(0o600))
            .map_err(|e| format!("failed to persist autopilot lease record: {e}"))
    }

    /// Acquire or renew the active replica lease at `at_ms`.
    pub fn try_become_leader(
        &self,
        at_ms: u64,
    ) -> std::result::Result<LeaseAcquireOutcome, String> {
        let _file_lock = self.lock_file()?;
        let existing = self.read_lease_locked()?;

        if let Some(rec) = &existing
            && rec.holder_id != self.holder_id
            && rec.expires_at_ms > at_ms
        {
            self.held_epoch.store(0, Ordering::Release);
            return Ok(LeaseAcquireOutcome::Standby {
                holder_id: rec.holder_id.clone(),
                fence_epoch: rec.fence_epoch,
            });
        }

        let my_epoch = self.held_epoch();
        let next_epoch = match existing {
            Some(rec)
                if rec.holder_id == self.holder_id
                    && my_epoch == Some(rec.fence_epoch)
                    && rec.expires_at_ms > at_ms =>
            {
                rec.fence_epoch
            }
            Some(rec) => rec.fence_epoch.saturating_add(1).max(1),
            None => 1,
        };

        let next = ReplicaLeaseRecord {
            holder_id: self.holder_id.clone(),
            fence_epoch: next_epoch,
            acquired_at_ms: at_ms,
            expires_at_ms: at_ms.saturating_add(self.lease_ttl_ms),
        };
        self.write_lease_locked(&next)?;
        self.held_epoch.store(next_epoch, Ordering::Release);
        Ok(LeaseAcquireOutcome::Leader {
            fence_epoch: next_epoch,
        })
    }

    /// Verify this replica holds the unfenced leader lease, renewing if still sole owner.
    pub fn verify_lease_at(&self, at_ms: u64) -> std::result::Result<u64, String> {
        let _file_lock = self.lock_file()?;
        let Some(my_epoch) = self.held_epoch() else {
            return Err(format!(
                "autopilot replica '{}' does not hold the active leader lease",
                self.holder_id
            ));
        };
        let Some(rec) = self.read_lease_locked()? else {
            self.held_epoch.store(0, Ordering::Release);
            return Err(format!(
                "autopilot replica '{}' lease missing; fenced",
                self.holder_id
            ));
        };
        if rec.holder_id != self.holder_id || rec.fence_epoch != my_epoch {
            self.held_epoch.store(0, Ordering::Release);
            return Err(format!(
                "autopilot replica '{}' fenced (held epoch {}, active holder '{}' epoch {})",
                self.holder_id, my_epoch, rec.holder_id, rec.fence_epoch
            ));
        }
        let renewed = ReplicaLeaseRecord {
            holder_id: rec.holder_id,
            fence_epoch: rec.fence_epoch,
            acquired_at_ms: rec.acquired_at_ms,
            expires_at_ms: at_ms.saturating_add(self.lease_ttl_ms),
        };
        self.write_lease_locked(&renewed)?;
        Ok(my_epoch)
    }

    /// Release the lease cleanly during graceful shutdown when still owned by this replica.
    pub fn release_lease(&self) -> std::result::Result<(), String> {
        let _file_lock = self.lock_file()?;
        let Some(my_epoch) = self.held_epoch() else {
            return Ok(());
        };
        if let Some(mut rec) = self.read_lease_locked()?
            && rec.holder_id == self.holder_id
            && rec.fence_epoch == my_epoch
        {
            rec.expires_at_ms = 0;
            self.write_lease_locked(&rec)?;
        }
        self.held_epoch.store(0, Ordering::Release);
        Ok(())
    }

    /// Load the last durably persisted outbox sequence cursor, if any.
    pub fn load_outbox_cursor(&self) -> std::result::Result<Option<u64>, String> {
        let _file_lock = self.lock_file()?;
        let path = self.state_dir.join(CURSOR_FILE_NAME);
        match read_bounded(&path, MAX_SMALL_FILE_BYTES) {
            Ok(bytes) => {
                let rec: OutboxCursorRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("corrupt autopilot outbox cursor: {e}"))?;
                Ok(Some(rec.last_seq))
            }
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("failed to read autopilot outbox cursor: {err}")),
        }
    }

    /// Durably persist `last_seq` only if this replica still holds the active fenced lease.
    pub fn save_outbox_cursor(&self, last_seq: u64, at_ms: u64) -> std::result::Result<(), String> {
        let fence_epoch = self.verify_lease_at(at_ms)?;
        let _file_lock = self.lock_file()?;
        let rec = OutboxCursorRecord {
            last_seq,
            fence_epoch,
            updated_at_ms: at_ms,
        };
        let bytes = serde_json::to_vec(&rec)
            .map_err(|e| format!("failed to encode autopilot outbox cursor: {e}"))?;
        atomic_write(&self.state_dir.join(CURSOR_FILE_NAME), &bytes, Some(0o600))
            .map_err(|e| format!("failed to persist autopilot outbox cursor: {e}"))
    }
}

impl AutopilotDurabilityPort for FileAutopilotStore {
    fn load_engine_state(&self) -> std::result::Result<Option<PersistedEngineState>, String> {
        let _file_lock = self.lock_file()?;
        let path = self.state_dir.join(ENGINE_STATE_FILE_NAME);
        match read_bounded(&path, MAX_STATE_FILE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("corrupt autopilot engine state: {e}")),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("failed to read autopilot engine state: {err}")),
        }
    }

    fn save_engine_state(&self, state: &PersistedEngineState) -> std::result::Result<(), String> {
        let _file_lock = self.lock_file()?;
        let bytes = serde_json::to_vec(state)
            .map_err(|e| format!("failed to encode autopilot engine state: {e}"))?;
        atomic_write(
            &self.state_dir.join(ENGINE_STATE_FILE_NAME),
            &bytes,
            Some(0o600),
        )
        .map_err(|e| format!("failed to persist autopilot engine state: {e}"))
    }

    fn verify_replica_fence(&self) -> std::result::Result<(), String> {
        self.verify_lease_at(now_ms()).map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{
        ApprovalCardStatus, AutopilotConfig, AutopilotEngine, BoxFuture, ClusterBackend,
        PrescriptionStatus, Tier0Tool, Tier1Action, Tier2Action, coalescer::AlertEvent,
    };
    use contracts::events::EventSeverity;
    use std::sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "gamja-autopilot-test-{label}-{}-{}",
                std::process::id(),
                now_ms()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a6_file_store_lease_fences_standby_and_stale_leader_and_persists_cursor() {
        let dir = TempDir::new("a6");
        let r1 = FileAutopilotStore::open(dir.path(), "replica-1", 1_000).unwrap();
        let r2 = FileAutopilotStore::open(dir.path(), "replica-2", 1_000).unwrap();

        assert_eq!(
            r1.try_become_leader(10_000).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 1 }
        );
        assert_eq!(
            r2.try_become_leader(10_100).unwrap(),
            LeaseAcquireOutcome::Standby {
                holder_id: "replica-1".into(),
                fence_epoch: 1,
            }
        );
        assert!(r2.verify_lease_at(10_100).is_err());
        assert!(r2.save_outbox_cursor(99, 10_100).is_err());

        r1.save_outbox_cursor(42, 10_200).unwrap();
        assert_eq!(r2.load_outbox_cursor().unwrap(), Some(42));

        // After TTL expiry (11_500 >= 10_200 + 1_000), replica-2 takes over with fence_epoch=2.
        assert_eq!(
            r2.try_become_leader(11_500).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
        // Stale replica-1 is now permanently fenced on both verify_lease_at and cursor writes.
        assert!(r1.verify_lease_at(11_550).is_err());
        assert!(r1.save_outbox_cursor(43, 11_550).is_err());
        assert_eq!(r2.load_outbox_cursor().unwrap(), Some(42));
    }

    struct MidRpcInspectBackend {
        state_dir: PathBuf,
        calls: AtomicUsize,
        captured_status_mid_rpc: StdMutex<Option<ApprovalCardStatus>>,
        captured_rx_mid_rpc: StdMutex<Option<PrescriptionStatus>>,
    }

    impl ClusterBackend for MidRpcInspectBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }

        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async move {
                self.calls.fetch_add(1, AtomicOrdering::AcqRel);
                let raw = read_bounded(
                    &self.state_dir.join(ENGINE_STATE_FILE_NAME),
                    MAX_STATE_FILE_BYTES,
                )
                .unwrap();
                let persisted: PersistedEngineState = serde_json::from_slice(&raw).unwrap();
                *self.captured_status_mid_rpc.lock().unwrap() =
                    persisted.cards.first().map(|c| c.status);
                *self.captured_rx_mid_rpc.lock().unwrap() =
                    persisted.prescriptions.first().map(|p| p.status);
                Err("simulated crash / connection drop mid-RPC".to_owned())
            })
        }
    }

    #[tokio::test]
    async fn a24_in_flight_ticket_persisted_before_tier2_rpc_prevents_reexecution_after_crash() {
        let dir = TempDir::new("a24");
        let store1 = Arc::new(FileAutopilotStore::open(dir.path(), "ap-1", 10_000).unwrap());
        assert_eq!(
            store1.try_become_leader(now_ms()).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 1 }
        );
        let backend = Arc::new(MidRpcInspectBackend {
            state_dir: dir.path().to_path_buf(),
            calls: AtomicUsize::new(0),
            captured_status_mid_rpc: StdMutex::new(None),
            captured_rx_mid_rpc: StdMutex::new(None),
        });
        let mut eng = AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            backend.clone(),
            store1.clone(),
        )
        .unwrap();

        let eval = eng
            .decide_now(AlertEvent {
                event_id: "a24-evt".into(),
                cluster: "prod".into(),
                zone: "az-a".into(),
                subject: "node-01".into(),
                event_type: "io.gamja.cluster.node_degraded".into(),
                severity: EventSeverity::Critical,
                timestamp_ms: 1_700_000_000_000,
                summary: "node-01 degraded".into(),
                details: serde_json::json!({ "offline_nodes": 1 }),
            })
            .await
            .unwrap();
        let card_id = eval.blocked_cards[0].card_id.clone();

        let err = eng
            .approve_card(&card_id, "sre-alice", 1_700_000_001_000)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("simulated crash"));
        assert_eq!(backend.calls.load(AtomicOrdering::Acquire), 1);
        assert_eq!(
            *backend.captured_status_mid_rpc.lock().unwrap(),
            Some(ApprovalCardStatus::InFlight)
        );
        assert_eq!(
            *backend.captured_rx_mid_rpc.lock().unwrap(),
            Some(PrescriptionStatus::InFlight)
        );
        drop(eng);
        store1.release_lease().unwrap();

        // Simulate process restart recovering from state_dir: card stays InFlight and cannot re-execute.
        let store2 = Arc::new(FileAutopilotStore::open(dir.path(), "ap-2", 10_000).unwrap());
        store2.try_become_leader(now_ms()).unwrap();
        let mut restarted =
            AutopilotEngine::with_durability(AutopilotConfig::default(), backend.clone(), store2)
                .unwrap();
        assert_eq!(
            restarted.approval_cards()[0].status,
            ApprovalCardStatus::InFlight
        );
        assert!(restarted.pending_cards().is_empty());
        assert!(matches!(
            restarted
                .approve_card(&card_id, "sre-alice", 1_700_000_002_000)
                .await,
            Err(crate::AutopilotError::CardAlreadyDecided(_))
        ));
        assert!(matches!(
            restarted.reject_card(&card_id, "sre-alice", "late", 1_700_000_002_000),
            Err(crate::AutopilotError::CardAlreadyDecided(_))
        ));
        assert_eq!(backend.calls.load(AtomicOrdering::Acquire), 1);
    }
}
