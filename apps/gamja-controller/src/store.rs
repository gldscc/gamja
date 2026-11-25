//! Durable `gamja-controller` state store:
//! - 64 MiB sparse `volume::Store` + `kv::Database` (`NAMESPACE = b"gamja-controller/v2"`)
//! - Bounded 4 MiB local `CatchupLog` file (`catchup.log`) for Raft-lite quorum replication
//! - Zero `pool` dependency, zero external database.

use crate::{
    audit::{AuditInput, append_audit_entry, list_audit_entries, verify_stored_audit_chain},
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use bytes::Bytes;
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, JoinTokenSummary, ReplicaGroupRecord},
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
        MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicateReply,
        ReplicatedBatch, ReplicatedEntry,
    },
};
use kv::{Database, Table, TableDefinition};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use transport::control::{Owner, Placement};
use volume::{Limits, Store, device::Group};

/// KV database namespace for `gamja-controller` v2 state.
pub const NAMESPACE: &[u8] = b"gamja-controller/v2";

/// Sparse `volume::Store` backing capacity (64 MiB).
pub const STATE_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;

/// Bounded local catch-up log ceiling (4 MiB).
pub const MAX_CATCHUP_LOG_BYTES: usize = 4 * 1024 * 1024;

const MAX_RECORDS: u64 = 65_536;
const COMMAND_MUTATION_TAG: &[u8] = b"CTL1";

const RAFT_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("raft_meta");
const OWNERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("owners");
const PLACEMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("placements");
const CLAIMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("claims");
const AGENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("agents");
const REPLICA_GROUPS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("replica_groups");
const CA_STATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ca_state");
const ISSUED_CERTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("issued_certs");
const JOIN_TOKENS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("join_tokens");
const AUDIT_LOG: TableDefinition<&[u8], &[u8]> = TableDefinition::new("audit_log");

const META_KEY: &[u8] = b"meta";
const CA_ROOT_KEY: &[u8] = b"root";

/// Durable consensus, discovery revision, and audit-chain cursor persisted in `raft_meta`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftMeta {
    pub current_term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voted_for: Option<ReplicaId>,
    pub committed_order: u64,
    pub applied_order: u64,
    pub applied_term: u64,
    pub revision: u64,
    pub audit_head_seq: u64,
    pub audit_head_hash: [u8; 32],
}

/// Atomic per-agent role/state update applied alongside a Tier 1 failover or recovery commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoleUpdate {
    pub replica_id: ReplicaId,
    pub role: ReplicaRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_state: Option<NodeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<AuthorityTerm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_order: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
}

/// Deterministic state-machine command replicated inside `ReplicatedBatch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerCommand {
    /// No-op barrier entry committed when a new leader takes office.
    Noop,
    /// Idempotently initialize the cluster Root CA in quorum KV state.
    InitCa { root: CaRootRecord },
    /// Persist a newly issued join token and append an audit entry.
    IssueJoinToken {
        record: JoinTokenRecord,
        audit: AuditInput,
    },
    /// Revoke an existing join token by ID and append an audit entry.
    RevokeJoinToken {
        token_id: [u8; 16],
        audit: AuditInput,
    },
    /// Atomically consume one use of a join token, advance `ca_state.next_serial`,
    /// record the issued certificate, and append an audit entry.
    EnrollCert {
        token_id: [u8; 16],
        now_ms: u64,
        cert_record: IssuedCertRecord,
        audit: AuditInput,
    },
    /// Atomically advance `ca_state.next_serial`, record a renewed cert, and append an audit entry.
    RenewCert {
        cert_record: IssuedCertRecord,
        audit: AuditInput,
    },
    /// Upsert an agent's heartbeat/topology record and bump discovery revision.
    UpsertAgent { record: Box<AgentRecord> },
    /// Upsert a Tier 1 replica group record and bump discovery revision.
    UpsertReplicaGroup { record: ReplicaGroupRecord },
    /// Legacy/v2 owner registration with immutable audit entry.
    RegisterOwner { owner: Owner, audit: AuditInput },
    /// Legacy/v2 placement binding with immutable audit entry.
    CreatePlacement {
        placement: Placement,
        audit: AuditInput,
    },
    /// Record an audited administrative action plus optional agent state / group updates.
    AdminAuditAndState {
        audit: AuditInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_state_update: Option<(ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<ReplicaGroupRecord>,
    },
    /// Atomically commit Tier 1 failover/recovery group metadata, agent role/state flips,
    /// and an optional immutable BLAKE3 audit entry, bumping discovery revision.
    CommitFailoverUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<ReplicaGroupRecord>,
        #[serde(default)]
        agent_updates: Vec<AgentRoleUpdate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
}

/// Result produced by deterministically applying one `ControllerCommand`.
#[derive(Clone, Debug)]
pub enum ApplyOutcome {
    Ok {
        revision: u64,
        audit: Option<Box<AuditEntry>>,
    },
    Rejected {
        kind: RejectedKind,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectedKind {
    NotFound,
    Unauthorized,
    Conflict,
    InvalidArgument,
    ResourceExhausted,
}

impl ApplyOutcome {
    pub fn into_result(self) -> Result<(u64, Option<AuditEntry>)> {
        match self {
            Self::Ok { revision, audit } => Ok((revision, audit.map(|b| *b))),
            Self::Rejected { kind, message } => Err(match kind {
                RejectedKind::NotFound => Error::NotFound,
                RejectedKind::Unauthorized => Error::Unauthorized,
                RejectedKind::Conflict => Error::Conflict(message),
                RejectedKind::InvalidArgument => {
                    Error::InvalidArgument("controller state transition rejected")
                }
                RejectedKind::ResourceExhausted => Error::ResourceExhausted(message),
            }),
        }
    }
}

/// Bounded 4 MiB durable local log storing `ReplicatedBatch`es for peer catch-up and restart recovery.
struct CatchupLog {
    path: PathBuf,
    batches: BTreeMap<u64, ReplicatedBatch>,
    approx_bytes: usize,
}

fn batch_entry_term(batch: &ReplicatedBatch) -> AuthorityTerm {
    batch
        .entries
        .last()
        .map_or(batch.term, |e| AuthorityTerm(e.epoch))
}

impl CatchupLog {
    fn open(path: PathBuf) -> Result<Self> {
        let mut batches = BTreeMap::new();
        let mut approx_bytes = 0usize;
        if path.is_file() {
            let mut file = File::open(&path)?;
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)?;
            let mut pos = 0usize;
            let mut valid_end = 0usize;
            while pos < raw.len() {
                if raw.len() - pos < 36 {
                    // Truncated tail frame after crash -> truncate cleanly.
                    break;
                }
                let len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                let checksum: [u8; 32] = raw[pos + 4..pos + 36].try_into().unwrap();
                pos += 36;
                if len == 0 || len > MAX_CATCHUP_LOG_BYTES || raw.len() - pos < len {
                    // Torn tail frame -> truncate cleanly.
                    break;
                }
                let payload = &raw[pos..pos + len];
                if blake3::hash(payload).as_bytes() != &checksum {
                    if pos + len == raw.len() {
                        // Torn tail frame checksum mismatch -> truncate cleanly.
                        break;
                    }
                    return Err(Error::Corruption(
                        "catchup.log mid-file BLAKE3 corruption detected".into(),
                    ));
                }
                let batch: ReplicatedBatch = serde_json::from_slice(payload).map_err(|_| {
                    Error::Corruption("corrupt ReplicatedBatch in catchup.log".into())
                })?;
                batch.validate()?;
                let order = batch.last_order();
                batches.insert(order, batch);
                approx_bytes += 36 + len;
                pos += len;
                valid_end = pos;
            }
            if valid_end < raw.len() {
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(valid_end as u64)?;
                file.sync_all()?;
            }
        }
        Ok(Self {
            path,
            batches,
            approx_bytes,
        })
    }

    fn last_cursor(&self, fallback_order: u64, fallback_term: u64) -> (u64, AuthorityTerm) {
        if let Some((&order, batch)) = self.batches.last_key_value() {
            (order, batch_entry_term(batch))
        } else {
            (fallback_order, AuthorityTerm(fallback_term))
        }
    }

    fn earliest_order(&self) -> u64 {
        self.batches
            .first_key_value()
            .map_or(0, |(_, b)| b.first_order())
    }

    fn term_at(&self, order: u64, applied_order: u64, applied_term: u64) -> Option<AuthorityTerm> {
        if order == 0 {
            return Some(AuthorityTerm::ZERO);
        }
        if let Some(batch) = self.batches.get(&order) {
            return Some(batch_entry_term(batch));
        }
        if order == applied_order {
            return Some(AuthorityTerm(applied_term));
        }
        None
    }

    fn get(&self, order: u64) -> Option<&ReplicatedBatch> {
        self.batches.get(&order)
    }

    fn append(&mut self, batch: ReplicatedBatch, committed_order: u64) -> Result<()> {
        let encoded = serde_json::to_vec(&batch).map_err(backend)?;
        let frame_len = 36 + encoded.len();
        if frame_len > MAX_CATCHUP_LOG_BYTES {
            return Err(Error::ResourceExhausted(
                "single replicated batch exceeds 4 MiB catch-up log bound".into(),
            ));
        }
        let order = batch.last_order();
        self.batches.insert(order, batch);
        self.approx_bytes = self.approx_bytes.saturating_add(frame_len);

        if self.approx_bytes > MAX_CATCHUP_LOG_BYTES {
            self.compact_and_rewrite(committed_order)?;
        } else {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            write_frame(&mut file, &encoded)?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// Remove all uncommitted batches with `order >= from_order` and rewrite `catchup.log` durably.
    fn truncate_from(&mut self, from_order: u64, committed_order: u64) -> Result<()> {
        if from_order <= committed_order {
            return Err(Error::Conflict(
                "cannot truncate committed Raft log entries".into(),
            ));
        }
        let removed = self.batches.split_off(&from_order);
        if !removed.is_empty() {
            self.rewrite_file()?;
        }
        Ok(())
    }

    fn compact_and_rewrite(&mut self, committed_order: u64) -> Result<()> {
        // Evict oldest committed entries until total size fits within MAX_CATCHUP_LOG_BYTES.
        while self.approx_bytes > MAX_CATCHUP_LOG_BYTES {
            let oldest_committed = self
                .batches
                .keys()
                .next()
                .copied()
                .filter(|&ord| ord <= committed_order);
            let Some(ord) = oldest_committed else {
                break;
            };
            if let Some(removed) = self.batches.remove(&ord) {
                let sz = serde_json::to_vec(&removed).map_or(0, |v| 36 + v.len());
                self.approx_bytes = self.approx_bytes.saturating_sub(sz);
            }
        }
        self.rewrite_file()
    }

    fn rewrite_file(&mut self) -> Result<()> {
        let tmp = self.path.with_extension("log.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        let mut total = 0usize;
        for batch in self.batches.values() {
            let encoded = serde_json::to_vec(batch).map_err(backend)?;
            write_frame(&mut file, &encoded)?;
            total += 36 + encoded.len();
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &self.path)?;
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        self.approx_bytes = total;
        Ok(())
    }
}

fn write_frame(file: &mut File, payload: &[u8]) -> io::Result<()> {
    let checksum = blake3::hash(payload);
    file.write_all(&(payload.len() as u32).to_be_bytes())?;
    file.write_all(checksum.as_bytes())?;
    file.write_all(payload)?;
    Ok(())
}

/// Durable controller storage engine (KV database + bounded 4 MiB catch-up log).
pub struct ControllerStore {
    group_id: ReplicaGroupId,
    replica_id: ReplicaId,
    db: Database,
    inner: Mutex<StoreInner>,
}

struct StoreInner {
    meta: RaftMeta,
    log: CatchupLog,
}

impl ControllerStore {
    /// Open or initialize the controller's 64 MiB sparse `volume::Store` + KV tables + catch-up log.
    pub fn open(state_dir: &Path, group_id: ReplicaGroupId, replica_id: ReplicaId) -> Result<Self> {
        if !state_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "controller state_dir must be absolute",
            ));
        }
        fs::create_dir_all(state_dir)?;
        let store_path = state_dir.join("controller.img");
        let log_path = state_dir.join("catchup.log");

        let db = Database::raw(open_or_create_store(&store_path)?, NAMESPACE)?;
        let tx = db.begin_write()?;
        tx.open_table(RAFT_META)?;
        tx.open_table(OWNERS)?;
        tx.open_table(PLACEMENTS)?;
        tx.open_table(CLAIMS)?;
        tx.open_table(AGENTS)?;
        tx.open_table(REPLICA_GROUPS)?;
        tx.open_table(CA_STATE)?;
        tx.open_table(ISSUED_CERTS)?;
        tx.open_table(JOIN_TOKENS)?;
        tx.open_table(AUDIT_LOG)?;
        tx.commit()?;

        let meta = read_raft_meta(&db)?;
        let log = CatchupLog::open(log_path)?;

        let store = Self {
            group_id,
            replica_id,
            db,
            inner: Mutex::new(StoreInner { meta, log }),
        };

        // Replay any already-committed entries from catchup.log that had not yet applied to KV.
        let committed = store.raft_meta().committed_order;
        if committed > store.raft_meta().applied_order {
            let _ = store.apply_committed_up_to(committed)?;
        }
        Ok(store)
    }

    pub fn group_id(&self) -> ReplicaGroupId {
        self.group_id
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica_id
    }

    pub fn raft_meta(&self) -> RaftMeta {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .meta
            .clone()
    }

    pub fn last_log_cursor(&self) -> (u64, AuthorityTerm) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term)
    }

    pub fn persist_term_and_vote(
        &self,
        new_term: u64,
        voted_for: Option<ReplicaId>,
    ) -> Result<RaftMeta> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if new_term < guard.meta.current_term {
            return Err(Error::Conflict("cannot regress persisted Raft term".into()));
        }
        let mut next = guard.meta.clone();
        next.current_term = new_term;
        next.voted_for = voted_for;
        let tx = self.db.begin_write()?;
        save_raft_meta(&tx, &next)?;
        tx.commit()?;
        guard.meta = next.clone();
        Ok(next)
    }

    /// Build a new `ReplicatedBatch` at `last_log_order + 1` and durably append it to `catchup.log`.
    pub fn stage_leader_batch(
        &self,
        term: AuthorityTerm,
        command: &ControllerCommand,
    ) -> Result<ReplicatedBatch> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if term.0 < guard.meta.current_term {
            return Err(Error::Conflict("stale leader term during staging".into()));
        }
        let (prev_order, prev_term) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let order = prev_order.checked_add(1).ok_or(Error::ResourceExhausted(
            "controller log order overflow".into(),
        ))?;
        let payload = Bytes::from(serde_json::to_vec(command).map_err(backend)?);
        let payload_hash = ChunkId::from_bytes(&payload);
        let batch = ReplicatedBatch {
            group: self.group_id,
            term,
            leader: self.replica_id,
            prev_order,
            prev_term,
            leader_commit: guard.meta.committed_order,
            entries: vec![ReplicatedEntry {
                order,
                epoch: term.0,
                origin_incarnation: self.replica_id.0,
                origin_sequence: order,
                mutation: COMMAND_MUTATION_TAG.to_vec(),
                payload,
                payload_hash,
            }],
        };
        batch.validate()?;
        let committed = guard.meta.committed_order;
        guard.log.append(batch.clone(), committed)?;
        Ok(batch)
    }

    /// Roll back an uncommitted staged entry when quorum replication fails.
    pub fn rollback_uncommitted_from(&self, from_order: u64) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let committed = guard.meta.committed_order;
        if from_order > committed {
            guard.log.truncate_from(from_order, committed)?;
        }
        Ok(())
    }

    /// Fetch batches strictly after `after_order` from local `catchup.log`.
    pub fn fetch_batches_after(
        &self,
        after_order: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> (u64, Vec<ReplicatedBatch>, bool) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let earliest = guard.log.earliest_order();
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        let mut has_more = false;
        for (&order, batch) in guard.log.batches.range((after_order.saturating_add(1))..) {
            let _ = order;
            let sz = batch.total_payload_bytes() + 256;
            if !out.is_empty()
                && (out.len() >= max_entries || total_bytes.saturating_add(sz) > max_bytes)
            {
                has_more = true;
                break;
            }
            out.push(batch.clone());
            total_bytes = total_bytes.saturating_add(sz);
        }
        (earliest, out, has_more)
    }

    /// Follower handler for `QuorumReplica::replicate_batch`:
    /// validates term & log predecessor, fsyncs `catchup.log`, and applies newly committed entries.
    pub fn handle_replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.group != self.group_id {
            return Err(Error::InvalidArgument(
                "replicated batch belongs to another controller group",
            ));
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if batch.term.0 < guard.meta.current_term {
            return Ok(ReplicateReply::StaleTerm {
                current_term: AuthorityTerm(guard.meta.current_term),
            });
        }
        if batch.term.0 > guard.meta.current_term {
            let mut next = guard.meta.clone();
            next.current_term = batch.term.0;
            next.voted_for = None;
            let tx = self.db.begin_write()?;
            save_raft_meta(&tx, &next)?;
            tx.commit()?;
            guard.meta = next;
        }

        let (last_order, last_term) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let batch_order = batch.last_order();

        // Already durably present at or below committed_order? Idempotent replay check.
        if batch_order <= guard.meta.committed_order {
            if let Some(existing) = guard.log.get(batch_order)
                && existing.entries.first().map(|e| e.payload_hash)
                    != batch.entries.first().map(|e| e.payload_hash)
            {
                return Err(Error::Corruption(
                    "committed controller log payload digest conflict".into(),
                ));
            }
            return Ok(ReplicateReply::Accepted {
                term: AuthorityTerm(guard.meta.current_term),
                durable_order: last_order,
            });
        }

        // If follower's log is behind `prev_order`, request catch-up via LogGap.
        if batch.prev_order > last_order {
            return Ok(ReplicateReply::LogGap {
                term: AuthorityTerm(guard.meta.current_term),
                last_durable_order: last_order,
                last_durable_term: last_term,
            });
        }

        // Check predecessor term match; if mismatch on uncommitted suffix, truncate uncommitted tail.
        let prev_term_actual = guard.log.term_at(
            batch.prev_order,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        if prev_term_actual != Some(batch.prev_term) {
            let committed = guard.meta.committed_order;
            let trunc_at = committed.saturating_add(1);
            guard.log.truncate_from(trunc_at, committed)?;
            let (new_last, new_term) = guard
                .log
                .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
            return Ok(ReplicateReply::LogGap {
                term: AuthorityTerm(guard.meta.current_term),
                last_durable_order: new_last,
                last_durable_term: new_term,
            });
        }

        // If an uncommitted entry already exists at `batch_order`, replace uncommitted suffix if needed.
        if last_order >= batch_order {
            let same = guard
                .log
                .get(batch_order)
                .is_some_and(|existing| existing.batch_digest() == batch.batch_digest());
            if !same {
                let committed = guard.meta.committed_order;
                guard.log.truncate_from(batch_order, committed)?;
                guard.log.append(batch.clone(), committed)?;
            }
        } else {
            let committed = guard.meta.committed_order;
            guard.log.append(batch.clone(), committed)?;
        }

        let (new_last_order, _) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let target_commit = batch.leader_commit.min(new_last_order);
        if target_commit > guard.meta.applied_order {
            apply_locked(&self.db, &mut guard, target_commit)?;
        }

        Ok(ReplicateReply::Accepted {
            term: AuthorityTerm(guard.meta.current_term),
            durable_order: new_last_order,
        })
    }

    /// Advance `committed_order` and deterministically apply all entries up to `target_commit`.
    pub fn apply_committed_up_to(&self, target_commit: u64) -> Result<Vec<(u64, ApplyOutcome)>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (last_order, _) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let capped = target_commit.min(last_order);
        apply_locked(&self.db, &mut guard, capped)
    }

    /// Serve `QuorumReplica::fetch_log` from the bounded local 4 MiB catch-up log.
    pub fn handle_fetch_log(&self, req: FetchLogRequest) -> Result<FetchLogReply> {
        req.validate()?;
        if req.group != self.group_id {
            return Err(Error::InvalidArgument("FetchLog group mismatch"));
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if req.min_term.0 > guard.meta.current_term {
            return Err(Error::Conflict(
                "controller replica has not observed requested min_term".into(),
            ));
        }
        let max_entries = (req.max_entries as usize).min(MAX_FETCH_LOG_ENTRIES);
        let max_bytes = (req.max_bytes as usize).min(MAX_FETCH_LOG_BYTES);
        let earliest = guard.log.earliest_order();
        let mut batches = Vec::new();
        let mut total_bytes = 0usize;
        let mut has_more = false;
        for (_, batch) in guard
            .log
            .batches
            .range((req.after_order.saturating_add(1))..)
        {
            let sz = batch.total_payload_bytes() + 256;
            if !batches.is_empty()
                && (batches.len() >= max_entries || total_bytes.saturating_add(sz) > max_bytes)
            {
                has_more = true;
                break;
            }
            batches.push(batch.clone());
            total_bytes = total_bytes.saturating_add(sz);
        }
        Ok(FetchLogReply {
            term: AuthorityTerm(guard.meta.current_term),
            leader_commit: guard.meta.committed_order,
            earliest_retained_order: earliest,
            batches,
            has_more,
        })
    }

    // -----------------------------------------------------------------------
    // Read-Only Queries
    // -----------------------------------------------------------------------

    pub fn get_ca_root(&self) -> Result<Option<CaRootRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(CA_STATE)?;
        let Some(val) = table.get(CA_ROOT_KEY)? else {
            return Ok(None);
        };
        let rec: CaRootRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt ca_state root record".into()))?;
        Ok(Some(rec))
    }

    pub fn get_join_token(&self, token_id: &[u8; 16]) -> Result<Option<JoinTokenRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(JOIN_TOKENS)?;
        let Some(val) = table.get(token_id.as_slice())? else {
            return Ok(None);
        };
        let rec: JoinTokenRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
        Ok(Some(rec))
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(JOIN_TOKENS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: JoinTokenRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            out.push(rec.summary());
        }
        out.sort_by_key(|s| (s.created_at_ms, s.token_id));
        Ok(out)
    }

    pub fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(AGENTS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: AgentRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
            out.push(rec);
        }
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(out)
    }

    pub fn find_agent_by_node_id(&self, node_id: &str) -> Result<Option<AgentRecord>> {
        let agents = self.list_agents()?;
        Ok(agents.into_iter().find(|a| a.node_id == node_id))
    }

    pub fn find_agent_by_replica_id(&self, replica_id: ReplicaId) -> Result<Option<AgentRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(AGENTS)?;
        let Some(val) = table.get(replica_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let rec: AgentRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
        Ok(Some(rec))
    }

    pub fn find_replica_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<Option<ReplicaGroupRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(REPLICA_GROUPS)?;
        let Some(val) = table.get(group_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
        Ok(Some(rec))
    }

    pub fn list_replica_groups(&self) -> Result<Vec<ReplicaGroupRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(REPLICA_GROUPS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
            out.push(rec);
        }
        out.sort_by_key(|g| g.group_id);
        Ok(out)
    }

    pub fn authorize_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(PLACEMENTS)?;
        let key = placement_key(placement);
        let expected = encode(placement)?;
        if table
            .get(key.as_slice())?
            .as_ref()
            .map(|entry| entry.value())
            != Some(expected.as_slice())
        {
            return Err(Error::Conflict(
                "controller has no matching approved placement".into(),
            ));
        }
        Ok(())
    }

    pub fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(Vec<AuditEntry>, u64, [u8; 32], bool)> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        let (entries, has_more) = list_audit_entries(&table, after_seq, limit)?;
        Ok((entries, meta.audit_head_seq, meta.audit_head_hash, has_more))
    }

    /// Verify the entire persisted BLAKE3 hash-chained `audit_log` table end-to-end.
    pub fn verify_full_audit_chain(&self) -> Result<usize> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        verify_stored_audit_chain(&table, meta.audit_head_seq, meta.audit_head_hash)
    }

    pub fn token_and_cert_counts(&self, now_ms: u64) -> Result<(usize, usize)> {
        let tx = self.db.begin_read()?;
        let tokens = tx.open_table(JOIN_TOKENS)?;
        let mut active_tokens = 0usize;
        for row in tokens.iter()? {
            let (_, val) = row?;
            let rec: JoinTokenRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            if rec.is_active(now_ms) {
                active_tokens += 1;
            }
        }
        let certs = tx.open_table(ISSUED_CERTS)?;
        let issued_certs = certs.len()? as usize;
        Ok((active_tokens, issued_certs))
    }
}

fn apply_locked(
    db: &Database,
    guard: &mut StoreInner,
    target_commit: u64,
) -> Result<Vec<(u64, ApplyOutcome)>> {
    let mut results = Vec::new();
    if target_commit > guard.meta.committed_order {
        guard.meta.committed_order = target_commit;
    }
    while guard.meta.applied_order < target_commit {
        let next_order = guard.meta.applied_order + 1;
        let batch = guard.log.get(next_order).cloned().ok_or_else(|| {
            Error::Corruption(format!(
                "missing committed batch at order {next_order} in catchup.log"
            ))
        })?;
        let entry = batch.entries.first().ok_or_else(|| {
            Error::Corruption("empty ReplicatedBatch in controller catchup.log".into())
        })?;
        if entry.mutation.as_slice() != COMMAND_MUTATION_TAG {
            return Err(Error::Corruption(
                "unexpected mutation tag in controller catchup.log".into(),
            ));
        }
        let cmd: ControllerCommand = serde_json::from_slice(&entry.payload)
            .map_err(|_| Error::Corruption("corrupt ControllerCommand JSON".into()))?;

        let tx = db.begin_write()?;
        let mut next_meta = guard.meta.clone();
        next_meta.committed_order = next_meta.committed_order.max(target_commit);
        next_meta.applied_order = next_order;
        next_meta.applied_term = batch_entry_term(&batch).0;

        let outcome = apply_command_in_tx(&tx, &mut next_meta, cmd)?;
        save_raft_meta(&tx, &next_meta)?;
        tx.commit()?;
        guard.meta = next_meta;
        results.push((next_order, outcome));
    }
    Ok(results)
}

fn apply_command_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<ApplyOutcome> {
    match cmd {
        ControllerCommand::Noop => Ok(ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        }),
        ControllerCommand::InitCa { root } => {
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            if ca_tbl.get(CA_ROOT_KEY)?.is_none() {
                let bytes = encode(&root)?;
                ca_tbl.insert(CA_ROOT_KEY, bytes.as_slice())?;
                meta.revision = meta.revision.saturating_add(1);
            }
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            })
        }
        ControllerCommand::IssueJoinToken { record, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            if tbl.len()? >= MAX_RECORDS {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::ResourceExhausted,
                    message: "join_tokens table limit reached".into(),
                });
            }
            let bytes = encode(&record)?;
            tbl.insert(record.token_id.as_slice(), bytes.as_slice())?;
            drop(tbl);
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            let mut tbl = tx.open_table(JOIN_TOKENS)?;
            let existing = tbl.get(token_id.as_slice())?.map(|g| g.value().to_vec());
            let Some(raw) = existing else {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::NotFound,
                    message: "join token not found".into(),
                });
            };
            let mut rec: JoinTokenRecord = serde_json::from_slice(&raw)
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            rec.revoked = true;
            let bytes = encode(&rec)?;
            tbl.insert(token_id.as_slice(), bytes.as_slice())?;
            drop(tbl);
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => {
            let mut tok_tbl = tx.open_table(JOIN_TOKENS)?;
            let raw_tok = tok_tbl
                .get(token_id.as_slice())?
                .map(|g| g.value().to_vec());
            let Some(raw_tok) = raw_tok else {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Unauthorized,
                    message: "join token not found".into(),
                });
            };
            let mut tok: JoinTokenRecord = serde_json::from_slice(&raw_tok)
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            if tok.revoked || now_ms >= tok.expires_at_ms {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Unauthorized,
                    message: "join token revoked or expired".into(),
                });
            }
            if tok.used_count >= tok.max_uses {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    message: "join token already consumed".into(),
                });
            }
            tok.used_count = tok.used_count.saturating_add(1);
            let tok_bytes = encode(&tok)?;
            tok_tbl.insert(token_id.as_slice(), tok_bytes.as_slice())?;
            drop(tok_tbl);

            // Advance CA next_serial atomically.
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            let raw_ca = ca_tbl
                .get(CA_ROOT_KEY)?
                .map(|g| g.value().to_vec())
                .ok_or_else(|| Error::Corruption("ca_state root missing during enroll".into()))?;
            let mut ca: CaRootRecord = serde_json::from_slice(&raw_ca)
                .map_err(|_| Error::Corruption("corrupt ca_state root".into()))?;
            if cert_record.serial >= ca.next_serial {
                ca.next_serial = cert_record.serial.saturating_add(1);
                let ca_bytes = encode(&ca)?;
                ca_tbl.insert(CA_ROOT_KEY, ca_bytes.as_slice())?;
            }
            drop(ca_tbl);

            let mut cert_tbl = tx.open_table(ISSUED_CERTS)?;
            let cert_bytes = encode(&cert_record)?;
            cert_tbl.insert(
                cert_record.serial.to_be_bytes().as_slice(),
                cert_bytes.as_slice(),
            )?;
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::RenewCert { cert_record, audit } => {
            let mut ca_tbl = tx.open_table(CA_STATE)?;
            let raw_ca = ca_tbl
                .get(CA_ROOT_KEY)?
                .map(|g| g.value().to_vec())
                .ok_or_else(|| Error::Corruption("ca_state root missing during renew".into()))?;
            let mut ca: CaRootRecord = serde_json::from_slice(&raw_ca)
                .map_err(|_| Error::Corruption("corrupt ca_state root".into()))?;
            if cert_record.serial >= ca.next_serial {
                ca.next_serial = cert_record.serial.saturating_add(1);
                let ca_bytes = encode(&ca)?;
                ca_tbl.insert(CA_ROOT_KEY, ca_bytes.as_slice())?;
            }
            drop(ca_tbl);

            let mut cert_tbl = tx.open_table(ISSUED_CERTS)?;
            let cert_bytes = encode(&cert_record)?;
            cert_tbl.insert(
                cert_record.serial.to_be_bytes().as_slice(),
                cert_bytes.as_slice(),
            )?;
            drop(cert_tbl);

            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::UpsertAgent { mut record } => {
            // Reconcile Tier 1 replica group registration & prevent stale-term Primary hijack.
            let group_id = record
                .last_status
                .as_ref()
                .and_then(|s| s.group_id)
                .filter(|_| record.role != ReplicaRole::Standalone);
            let reported_term = record
                .last_status
                .as_ref()
                .map_or(AuthorityTerm(1), |s| s.last_term);
            if let Some(gid) = group_id {
                let existing_group = {
                    let grp_tbl = tx.open_table(REPLICA_GROUPS)?;
                    grp_tbl
                        .get(gid.as_bytes().as_slice())?
                        .map(|g| {
                            serde_json::from_slice::<ReplicaGroupRecord>(g.value()).map_err(|_| {
                                Error::Corruption("corrupt replica_groups record".into())
                            })
                        })
                        .transpose()?
                };
                match existing_group {
                    Some(mut grp) => {
                        let mut grp_changed = false;
                        if !grp.members.contains(&record.replica_id)
                            && grp.members.len() < MAX_REPLICAS_PER_GROUP
                        {
                            grp.members.push(record.replica_id);
                            grp.members.sort();
                            grp_changed = true;
                        }
                        if reported_term < grp.term {
                            // Returning stale-term replica MUST NOT reclaim Primary in discovery.
                            if record.replica_id != grp.leader_replica {
                                record.role = ReplicaRole::Follower;
                                if let Some(st) = record.last_status.as_mut() {
                                    st.role = ReplicaRole::Follower;
                                }
                                record.node_state = NodeState::Fenced;
                            }
                        } else if reported_term == grp.term {
                            if record.role == ReplicaRole::Primary
                                && record.replica_id != grp.leader_replica
                            {
                                if grp.last_promotion_ms == 0 {
                                    let cur_leader_is_follower = {
                                        let agents_tbl = tx.open_table(AGENTS)?;
                                        agents_tbl
                                            .get(grp.leader_replica.as_bytes().as_slice())?
                                            .and_then(|g| {
                                                serde_json::from_slice::<AgentRecord>(g.value())
                                                    .ok()
                                            })
                                            .is_some_and(|a| a.role == ReplicaRole::Follower)
                                    };
                                    if cur_leader_is_follower {
                                        grp.leader_replica = record.replica_id;
                                        grp_changed = true;
                                    } else {
                                        record.role = ReplicaRole::Follower;
                                    }
                                } else {
                                    record.role = ReplicaRole::Follower;
                                }
                            }
                        } else {
                            // Strictly higher term observed from a live agent.
                            grp.term = reported_term;
                            if record.role == ReplicaRole::Primary {
                                grp.leader_replica = record.replica_id;
                            }
                            grp_changed = true;
                        }
                        if grp_changed {
                            let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
                            let grp_bytes = encode(&grp)?;
                            grp_tbl.insert(gid.as_bytes().as_slice(), grp_bytes.as_slice())?;
                        }
                    }
                    None if record.role == ReplicaRole::Primary => {
                        let init_term = if reported_term.0 == 0 {
                            AuthorityTerm(1)
                        } else {
                            reported_term
                        };
                        // Gather any Followers for this group that already sent heartbeats
                        // before the Primary finished booting.
                        let mut members = vec![record.replica_id];
                        let agents_tbl = tx.open_table(AGENTS)?;
                        for row in agents_tbl.iter()? {
                            let (_, val) = row?;
                            if let Ok(existing) = serde_json::from_slice::<AgentRecord>(val.value())
                                && existing.last_status.as_ref().and_then(|s| s.group_id)
                                    == Some(gid)
                                && !members.contains(&existing.replica_id)
                                && members.len() < MAX_REPLICAS_PER_GROUP
                            {
                                members.push(existing.replica_id);
                            }
                        }
                        drop(agents_tbl);
                        members.sort();
                        let new_grp = ReplicaGroupRecord {
                            group_id: gid,
                            leader_replica: record.replica_id,
                            term: init_term,
                            members,
                            erasure: None,
                            last_promotion_ms: 0,
                            sub_quorum_fail_closed: false,
                        };
                        let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
                        let grp_bytes = encode(&new_grp)?;
                        grp_tbl.insert(gid.as_bytes().as_slice(), grp_bytes.as_slice())?;
                    }
                    None => {
                        // A Follower heartbeated before its Primary established the group:
                        // store it in AGENTS and wait for the Primary to register the group so
                        // FailoverReconciler never prematurely promotes during initial bootstrap.
                    }
                }
            }

            let mut tbl = tx.open_table(AGENTS)?;
            if tbl.get(record.replica_id.as_bytes().as_slice())?.is_none()
                && tbl.len()? >= MAX_RECORDS
            {
                return Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::ResourceExhausted,
                    message: "agents table limit reached".into(),
                });
            }
            let bytes = encode(&record)?;
            tbl.insert(record.replica_id.as_bytes().as_slice(), bytes.as_slice())?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            })
        }
        ControllerCommand::UpsertReplicaGroup { record } => {
            let mut tbl = tx.open_table(REPLICA_GROUPS)?;
            let bytes = encode(&record)?;
            tbl.insert(record.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            })
        }
        ControllerCommand::RegisterOwner { owner, audit } => {
            let mut tbl = tx.open_table(OWNERS)?;
            let bytes = encode(&owner)?;
            if let Err(err) = insert_bounded(&mut tbl, &owner.pool, &bytes, MAX_RECORDS) {
                return Ok(error_to_rejected(err));
            }
            drop(tbl);
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::CreatePlacement { placement, audit } => {
            {
                let owners = tx.open_table(OWNERS)?;
                let expected = encode(&placement.owner)?;
                if owners
                    .get(placement.owner.pool.as_slice())?
                    .as_ref()
                    .map(|entry| entry.value())
                    != Some(expected.as_slice())
                {
                    return Ok(ApplyOutcome::Rejected {
                        kind: RejectedKind::Conflict,
                        message: "place a registered owner with its exact binding".into(),
                    });
                }
            }
            let key = placement_key(&placement);
            {
                let mut claims = tx.open_table(CLAIMS)?;
                if let Err(err) =
                    insert_bounded(&mut claims, &placement.owner.pool, &key, MAX_RECORDS)
                {
                    return Ok(error_to_rejected(err));
                }
            }
            {
                let mut placements = tx.open_table(PLACEMENTS)?;
                let bytes = encode(&placement)?;
                if let Err(err) = insert_bounded(&mut placements, &key, &bytes, MAX_RECORDS) {
                    return Ok(error_to_rejected(err));
                }
            }
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => {
            if let Some((replica_id, new_state)) = agent_state_update {
                let mut tbl = tx.open_table(AGENTS)?;
                if let Some(raw) = tbl
                    .get(replica_id.as_bytes().as_slice())?
                    .map(|g| g.value().to_vec())
                {
                    let mut rec: AgentRecord = serde_json::from_slice(&raw)
                        .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
                    rec.node_state = new_state;
                    if let Some(st) = rec.last_status.as_mut() {
                        st.node_state = new_state;
                    }
                    let bytes = encode(&rec)?;
                    tbl.insert(replica_id.as_bytes().as_slice(), bytes.as_slice())?;
                }
            }
            if let Some(group) = group_update {
                let mut tbl = tx.open_table(REPLICA_GROUPS)?;
                let bytes = encode(&group)?;
                tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            }
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            let entry = append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                audit,
            )?;
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: Some(Box::new(entry)),
            })
        }
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => {
            if let Some(group) = group_update {
                let mut tbl = tx.open_table(REPLICA_GROUPS)?;
                let bytes = encode(&group)?;
                tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
            }
            if !agent_updates.is_empty() {
                let mut tbl = tx.open_table(AGENTS)?;
                for upd in agent_updates {
                    if let Some(raw) = tbl
                        .get(upd.replica_id.as_bytes().as_slice())?
                        .map(|g| g.value().to_vec())
                    {
                        let mut rec: AgentRecord = serde_json::from_slice(&raw)
                            .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
                        rec.role = upd.role;
                        if let Some(state) = upd.node_state {
                            rec.node_state = state;
                        }
                        if let Some(hb) = upd.heartbeat_ms {
                            rec.last_heartbeat_ms = hb;
                        }
                        if let Some(st) = rec.last_status.as_mut() {
                            st.role = upd.role;
                            if let Some(state) = upd.node_state {
                                st.node_state = state;
                            }
                            if let Some(term) = upd.term {
                                st.last_term = term;
                                if let Some(repl) = st.replication.as_mut() {
                                    repl.role = upd.role;
                                    repl.term = term;
                                }
                            }
                            if let Some(ord) = upd.durable_order {
                                st.last_order = st.last_order.max(ord);
                                st.committed_order = st.committed_order.max(ord);
                                st.applied_order = st.applied_order.max(ord);
                            }
                        }
                        let bytes = encode(&rec)?;
                        tbl.insert(upd.replica_id.as_bytes().as_slice(), bytes.as_slice())?;
                    }
                }
            }
            let entry = if let Some(audit_input) = audit {
                let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
                Some(Box::new(append_audit_entry(
                    &mut audit_tbl,
                    &mut meta.audit_head_seq,
                    &mut meta.audit_head_hash,
                    audit_input,
                )?))
            } else {
                None
            };
            meta.revision = meta.revision.saturating_add(1);
            Ok(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: entry,
            })
        }
    }
}

fn error_to_rejected(err: Error) -> ApplyOutcome {
    match err {
        Error::NotFound => ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            message: "not found".into(),
        },
        Error::Unauthorized => ApplyOutcome::Rejected {
            kind: RejectedKind::Unauthorized,
            message: "unauthorized".into(),
        },
        Error::Conflict(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            message: msg,
        },
        Error::ResourceExhausted(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::ResourceExhausted,
            message: msg,
        },
        other => ApplyOutcome::Rejected {
            kind: RejectedKind::InvalidArgument,
            message: other.to_string(),
        },
    }
}

fn open_or_create_store(path: &Path) -> Result<Arc<Store>> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.is_dir()
    {
        fs::create_dir_all(parent)?;
    }
    let group = match Group::open(&[path.to_path_buf()]) {
        Ok(group) => group,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            match Group::create_image(path, STATE_CAPACITY_BYTES) {
                Ok(group) => group,
                Err(Error::Io(create_error))
                    if create_error.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Group::open(&[path.to_path_buf()])?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

fn read_raft_meta(db: &Database) -> Result<RaftMeta> {
    let tx = db.begin_read()?;
    read_raft_meta_in_read(&tx)
}

fn read_raft_meta_in_read(tx: &kv::ReadTransaction) -> Result<RaftMeta> {
    let table = tx.open_table(RAFT_META)?;
    let Some(val) = table.get(META_KEY)? else {
        return Ok(RaftMeta::default());
    };
    serde_json::from_slice(val.value())
        .map_err(|_| Error::Corruption("corrupt raft_meta record".into()))
}

fn save_raft_meta(tx: &kv::WriteTransaction<'_>, meta: &RaftMeta) -> Result<()> {
    let mut table = tx.open_table(RAFT_META)?;
    let bytes = encode(meta)?;
    table.insert(META_KEY, bytes.as_slice())?;
    Ok(())
}

fn insert_bounded(
    table: &mut Table<'_, '_, &[u8], &[u8]>,
    key: &[u8],
    value: &[u8],
    max_records: u64,
) -> Result<()> {
    if let Some(saved) = table.get(key)? {
        return if saved.value() == value {
            Ok(())
        } else {
            Err(Error::Conflict(
                "control topology binding already exists".into(),
            ))
        };
    }
    if table.len()? >= max_records {
        return Err(Error::ResourceExhausted(
            "control topology record limit reached".into(),
        ));
    }
    table.insert(key, value)?;
    Ok(())
}

fn placement_key(placement: &Placement) -> [u8; 28] {
    let mut key = [0; 28];
    key[..16].copy_from_slice(&placement.gateway_pool);
    key[16..24].copy_from_slice(&placement.owner.dataset.to_be_bytes());
    key[24..].copy_from_slice(&placement.shard.to_be_bytes());
    key
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(backend)
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Backend(Box::new(error))
}
