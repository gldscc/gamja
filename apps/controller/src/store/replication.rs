use super::{
    COMMAND_CODEC, COMMAND_MUTATION_TAG, ControllerStore, apply::apply_locked, save_raft_meta,
};
use crate::store::commands::{ApplyOutcome, ControllerCommand};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
    ReplicateReply, ReplicatedBatch, ReplicatedEntry,
};
use model::{ChunkId, Error, Result};

impl ControllerStore {
    /// Build a new `ReplicatedBatch` at `last_log_order + 1` and durably append it to `catchup.log`.
    pub fn stage_leader_batch(
        &self,
        term: AuthorityTerm,
        command: &ControllerCommand,
    ) -> Result<ReplicatedBatch> {
        let mut guard = self.lock_inner()?;
        if term.0 < guard.meta.current_term {
            return Err(Error::Conflict("stale leader term during staging".into()));
        }
        let (prev_order, prev_term) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let order = prev_order.checked_add(1).ok_or(Error::ResourceExhausted(
            "controller log order overflow".into(),
        ))?;
        let payload = Bytes::from(COMMAND_CODEC.encode(command)?);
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
        self.publish_cursor_snapshot(&guard);
        Ok(batch)
    }

    /// Roll back an uncommitted staged entry when quorum replication fails.
    pub fn rollback_uncommitted_from(&self, from_order: u64) -> Result<()> {
        let mut guard = self.lock_inner()?;
        let committed = guard.meta.committed_order;
        if from_order > committed {
            guard.log.truncate_from(from_order, committed)?;
            self.publish_cursor_snapshot(&guard);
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
        let Ok(guard) = self.lock_inner() else {
            return (0, Vec::new(), false);
        };
        let earliest = guard.log.earliest_order();
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        let mut has_more = false;
        for (&order, (batch, _)) in guard.log.batches.range((after_order.saturating_add(1))..) {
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
                "replicated batch belongs to another controller group".into(),
            ));
        }

        let mut guard = self.lock_inner()?;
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
            self.publish_cursor_snapshot(&guard);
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
            self.publish_cursor_snapshot(&guard);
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
        let mut log_mutated = false;
        if last_order >= batch_order {
            let same = guard
                .log
                .get(batch_order)
                .is_some_and(|existing| existing.batch_digest() == batch.batch_digest());
            if !same {
                let committed = guard.meta.committed_order;
                guard.log.truncate_from(batch_order, committed)?;
                guard.log.append(batch.clone(), committed)?;
                log_mutated = true;
            }
        } else {
            let committed = guard.meta.committed_order;
            guard.log.append(batch.clone(), committed)?;
            log_mutated = true;
        }

        let (new_last_order, _) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let target_commit = batch.leader_commit.min(new_last_order);
        if target_commit > guard.meta.applied_order {
            apply_locked(
                &self.db,
                &self.snapshot,
                &self.outbox_tx,
                &mut guard,
                target_commit,
            )?;
        } else if log_mutated {
            self.publish_cursor_snapshot(&guard);
        }

        Ok(ReplicateReply::Accepted {
            term: AuthorityTerm(guard.meta.current_term),
            durable_order: new_last_order,
        })
    }

    /// Advance `committed_order` and deterministically apply all entries up to `target_commit`.
    pub fn apply_committed_up_to(&self, target_commit: u64) -> Result<Vec<(u64, ApplyOutcome)>> {
        let mut guard = self.lock_inner()?;
        let (last_order, _) = guard
            .log
            .last_cursor(guard.meta.applied_order, guard.meta.applied_term);
        let capped = target_commit.min(last_order);
        apply_locked(
            &self.db,
            &self.snapshot,
            &self.outbox_tx,
            &mut guard,
            capped,
        )
    }

    /// Serve `QuorumReplica::fetch_log` from the bounded local 4 MiB catch-up log.
    pub fn handle_fetch_log(&self, req: FetchLogRequest) -> Result<FetchLogReply> {
        req.validate()?;
        if req.group != self.group_id {
            return Err(Error::InvalidArgument("FetchLog group mismatch".into()));
        }
        let guard = self.lock_inner()?;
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
        for (_, (batch, _)) in guard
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
}
