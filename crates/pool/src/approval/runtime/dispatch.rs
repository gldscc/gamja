//! Group-commit batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

use super::{Action, Control, Outcome, QuorumMode, Reply, Runtime};
use crate::{block, files_approval as files, object_approval as s3};
use bytes::Bytes;
use contracts::{block::BlockAdmin, replication::ReplicatedEntry};
use model::{
    ChunkId, Error, Result,
    io::{self, Class, trace},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    time::Duration,
};
use volume::journal::approval::{BatchOutcomes, BatchRecord, Decision, MAX_BATCH, Work};

enum PreparedStage {
    Block(block::approval::PreparedStage),
    Files(Box<files::PreparedStage>),
    Put(Box<s3::PreparedStage>),
    Manifest(Box<crate::replication::ManifestPreparedStage>),
    TableKv(Box<crate::approval::table_kv::TableKvPreparedStage>),
}

enum PreparedContext {
    Block(
        Arc<block::NativeBlockShard>,
        block::approval::PreparedContext,
    ),
    Files(files::PreparedContext),
    Put(s3::PreparedContext),
    Manifest(crate::replication::ManifestPreparedContext),
    TableKv(crate::approval::table_kv::TableKvPreparedContext),
}

impl Runtime {
    /// Completes 1 barrier or 1..=MAX_BATCH mutually non-conflicting mutations on one lane
    /// (Group Commit). All client responses are sent only after footprints and the lane have
    /// been released, so follow-on requests immediately observe the new view.
    /// Returns the number of settled commands (0 if timed out or closed and idle).
    pub fn dispatch_batch(&self, wait: Duration) -> Result<usize> {
        let executor = &self.bound.shared.executor;
        let mut replies: [Option<Reply>; MAX_BATCH] = std::array::from_fn(|_| None);
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| {
                let pool = &self.bound.pool;
                let shared = &self.bound.shared;
                match work {
                    Work::Barrier(receipt, job) => {
                        replies[0] = Some(job.reply);
                        drop(job.queued);
                        let outcome = io::with_class(job.action.class(), || {
                            trace::with_trace(job.trace, || {
                                self.require_writable()?;
                                match job.action {
                                    Action::Flush(owner, access) => {
                                        block::approval::validate_barrier(
                                            &owner,
                                            &shared.block,
                                            access,
                                        )?;
                                        Ok(Outcome::Complete)
                                    }
                                    Action::FileCommit(files, inode, offset, count) => {
                                        files::validate_commit(&files, inode, offset, count)?;
                                        Ok(Outcome::Complete)
                                    }
                                    Action::Control(owner, volume, epoch, control) => {
                                        match control {
                                            Control::Create(bytes) => {
                                                owner.create(volume, epoch, bytes)?
                                            }
                                            Control::Grant(attachment) => {
                                                owner.grant(volume, epoch, attachment)?
                                            }
                                            Control::Revoke(attachment) => {
                                                owner.revoke(volume, epoch, attachment)?
                                            }
                                            Control::Delete => {
                                                self.settle_pending(|| {
                                                    shared
                                                        .block
                                                        .has_pending_volume(owner.shard(), volume)
                                                })?;
                                                owner.delete(volume, epoch)?;
                                            }
                                        }
                                        Ok(Outcome::Complete)
                                    }
                                    _ => Err(Error::Corruption(
                                        "approval command and reservation differ".into(),
                                    )),
                                }
                            })
                        });
                        BatchOutcomes::single((receipt, outcome))
                    }
                    Work::Mutations(items, publication) => {
                        let count = items.len();
                        let mut receipts = [None; MAX_BATCH];
                        let mut outcomes: [Option<Result<Outcome>>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut stages: [Option<PreparedStage>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut contexts: [Option<PreparedContext>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut survivor_indices = [0usize; MAX_BATCH];
                        let mut survivor_count = 0usize;
                        let mut batch_class = Class::Block;

                        // Pre-write Tier 1 authority check BEFORE assigning lane sequences or disk I/O.
                        let active_quorum = match self.quorum_mode() {
                            Ok(QuorumMode::Primary(coord)) => match coord.begin_batch_guard() {
                                Ok((term, guard)) => Some((coord, term, guard)),
                                Err(error) => {
                                    let mut batch_outcomes = BatchOutcomes::new();
                                    for (idx, (receipt, job)) in items.into_iter().enumerate() {
                                        replies[idx] = Some(job.reply);
                                        drop(job.queued);
                                        batch_outcomes
                                            .push((receipt, Err(replicate_batch_error(&error))));
                                    }
                                    return batch_outcomes;
                                }
                            },
                            Ok(QuorumMode::Follower) => {
                                let error = Error::Conflict(
                                    "Tier 1 replica is a Follower; writes must route to the active Primary"
                                        .into(),
                                );
                                let mut batch_outcomes = BatchOutcomes::new();
                                for (idx, (receipt, job)) in items.into_iter().enumerate() {
                                    replies[idx] = Some(job.reply);
                                    drop(job.queued);
                                    batch_outcomes
                                        .push((receipt, Err(replicate_batch_error(&error))));
                                }
                                return batch_outcomes;
                            }
                            Ok(QuorumMode::Standalone) => None,
                            Err(error) => {
                                publication.fence();
                                let mut batch_outcomes = BatchOutcomes::new();
                                for (idx, (receipt, job)) in items.into_iter().enumerate() {
                                    replies[idx] = Some(job.reply);
                                    drop(job.queued);
                                    batch_outcomes
                                        .push((receipt, Err(replicate_batch_error(&error))));
                                }
                                return batch_outcomes;
                            }
                        };

                        // Phase 1: per-item protocol pre-checks & validate_epoch BEFORE
                        // assigning contiguous lane sequences or issuing disk I/O.
                        for (idx, (receipt, job)) in items.into_iter().enumerate() {
                            receipts[idx] = Some(receipt);
                            replies[idx] = Some(job.reply);
                            drop(job.queued);
                            let class = job.action.class();
                            let prepared = io::with_class(class, || {
                                trace::with_trace(job.trace, || match job.action {
                                    Action::Block(owner, mutation) => mutation
                                        .prepare_batch(&owner, &shared.block, &publication)
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Block(stage),
                                                PreparedContext::Block(owner, ctx),
                                            )
                                        }),
                                    Action::Files(files, mutation, check, allow_fallback) => {
                                        mutation
                                            .prepare_batch_with_fallback(
                                                pool,
                                                &files,
                                                &shared.files,
                                                &publication,
                                                check,
                                                allow_fallback,
                                            )
                                            .map(|(stage, ctx)| {
                                                (
                                                    PreparedStage::Files(Box::new(stage)),
                                                    PreparedContext::Files(ctx),
                                                )
                                            })
                                    }
                                    Action::Put(mutation, epoch) => mutation
                                        .prepare_batch(
                                            pool,
                                            &shared.objects,
                                            &publication,
                                            survivor_count,
                                            epoch,
                                        )
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Put(Box::new(stage)),
                                                PreparedContext::Put(ctx),
                                            )
                                        }),
                                    Action::StripeManifest(manifest, expected_epoch) => shared
                                        .manifests
                                        .prepare_batch(&manifest, expected_epoch)
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Manifest(Box::new(stage)),
                                                PreparedContext::Manifest(ctx),
                                            )
                                        }),
                                    Action::DeleteStripeManifest(segment, expected_epoch) => shared
                                        .manifests
                                        .prepare_delete_batch(segment, expected_epoch)
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Manifest(Box::new(stage)),
                                                PreparedContext::Manifest(ctx),
                                            )
                                        }),
                                    Action::TableKvBatch(table_id, encoded_ops) => {
                                        crate::approval::table_kv::prepare_batch(
                                            &pool.store,
                                            table_id,
                                            encoded_ops,
                                        )
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::TableKv(Box::new(stage)),
                                                PreparedContext::TableKv(ctx),
                                            )
                                        })
                                    }
                                    _ => Err(Error::Corruption(
                                        "approval command and reservation differ".into(),
                                    )),
                                })
                            });
                            match prepared {
                                Ok((stage, ctx)) => {
                                    if survivor_count == 0 {
                                        batch_class = class;
                                    }
                                    stages[survivor_count] = Some(stage);
                                    contexts[survivor_count] = Some(ctx);
                                    survivor_indices[survivor_count] = idx;
                                    survivor_count += 1;
                                }
                                Err(error) => {
                                    if matches!(error, Error::OutcomeUnknown(_)) {
                                        publication.fence();
                                    }
                                    outcomes[idx] = Some(Err(error));
                                }
                            }
                        }

                        // Phase 2: single lane group commit + projection for all survivors.
                        if survivor_count != 0 && publication.healthy().is_ok() {
                            let mut frame_storage: [[&[u8]; crate::blob::journal::MAX_FRAMES];
                                MAX_BATCH] = [[&[]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH];
                            let mut records = Vec::with_capacity(survivor_count);
                            for ((s_idx, stage_slot), frame_buf) in stages[..survivor_count]
                                .iter_mut()
                                .enumerate()
                                .zip(frame_storage[..survivor_count].iter_mut())
                            {
                                let batch_index = survivor_indices[s_idx];
                                let Some(stage) = stage_slot.as_mut() else {
                                    continue;
                                };
                                match stage {
                                    PreparedStage::Block(stage) => {
                                        let (epoch, encoded, body) = stage.batch_parts();
                                        let frames: &[&[u8]] = if body.is_empty() {
                                            &[]
                                        } else {
                                            frame_buf[0] = body;
                                            &frame_buf[..1]
                                        };
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames,
                                        });
                                    }
                                    PreparedStage::Files(stage) => {
                                        let (epoch, encoded, body) = stage.batch_parts();
                                        frame_buf[0] = body;
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames: &frame_buf[..1],
                                        });
                                    }
                                    PreparedStage::Put(stage) => {
                                        let (epoch, encoded, descriptor, frames_iter) =
                                            stage.batch_parts();
                                        let mut frame_count = 0usize;
                                        for frame in frames_iter {
                                            frame_buf[frame_count] = frame;
                                            frame_count += 1;
                                        }
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor,
                                            frames: &frame_buf[..frame_count],
                                        });
                                    }
                                    PreparedStage::Manifest(stage) => {
                                        let (epoch, encoded, payload) = stage.batch_parts();
                                        let frames: &[&[u8]] = if payload.is_empty() {
                                            &[]
                                        } else {
                                            frame_buf[0] = payload;
                                            &frame_buf[..1]
                                        };
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames,
                                        });
                                    }
                                    PreparedStage::TableKv(stage) => {
                                        let (epoch, encoded, payload) = stage.batch_parts();
                                        frame_buf[0] = payload;
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames: &frame_buf[..1],
                                        });
                                    }
                                }
                            }
                            let commit_result = io::with_class(batch_class, || {
                                let project_fn =
                                    |s_idx: usize,
                                     payload: volume::journal::approval::Payload<'_>,
                                     record: &volume::journal::Record| {
                                        let Some(ctx) = contexts[s_idx].as_mut() else {
                                            return Err(Error::OutcomeUnknown(
                                                "missing survivor context".into(),
                                            ));
                                        };
                                        match ctx {
                                            PreparedContext::Block(_, ctx) => {
                                                ctx.project(&shared.block, payload, record)
                                            }
                                            PreparedContext::Files(ctx) => {
                                                ctx.project(&shared.files, payload, record)
                                            }
                                            PreparedContext::Put(ctx) => {
                                                ctx.project(&shared.objects, payload, record)
                                            }
                                            PreparedContext::Manifest(ctx) => {
                                                ctx.project(&shared.manifests, payload, record)
                                            }
                                            PreparedContext::TableKv(ctx) => {
                                                ctx.project(&pool.store, payload, record)
                                            }
                                        }
                                    };
                                if let Some((coord, term, _quorum_guard)) = active_quorum {
                                    // Snapshot contiguous payloads for quorum wire fan-out ONLY
                                    // when Tier 1 replication is active (zero overhead when None).
                                    let mut payload_bytes = 0usize;
                                    for rec in &records {
                                        payload_bytes =
                                            payload_bytes.saturating_add(rec.descriptor.len());
                                        for frame in rec.frames {
                                            payload_bytes =
                                                payload_bytes.saturating_add(frame.len());
                                        }
                                    }
                                    let _repl_mem = pool.store.reserve_memory(payload_bytes)?;
                                    let mut wire_payloads = Vec::with_capacity(records.len());
                                    for rec in &records {
                                        let mut buf = Vec::with_capacity(
                                            rec.descriptor.len()
                                                + rec.frames.iter().map(|f| f.len()).sum::<usize>(),
                                        );
                                        buf.extend_from_slice(rec.descriptor);
                                        for frame in rec.frames {
                                            buf.extend_from_slice(frame);
                                        }
                                        wire_payloads.push(Bytes::from(buf));
                                    }
                                    publication.commit_batch_replicated(
                                        term.get(),
                                        &mut records,
                                        |_lane, published| {
                                            let mut entries = Vec::with_capacity(published.len());
                                            for (record, payload) in
                                                published.iter().zip(wire_payloads)
                                            {
                                                let decision = Decision::decode(record)?;
                                                let (origin_incarnation, origin_sequence) =
                                                    decision.origin.ok_or_else(|| {
                                                        Error::Corruption(
                                                            "replicated decision missing origin"
                                                                .into(),
                                                        )
                                                    })?;
                                                entries.push(ReplicatedEntry {
                                                    order: decision.order,
                                                    epoch: decision.epoch,
                                                    origin_incarnation,
                                                    origin_sequence,
                                                    mutation: decision.mutation.to_vec(),
                                                    payload_hash: ChunkId(record.extent().hash()),
                                                    payload,
                                                });
                                            }
                                            coord.replicate_entries(entries)
                                        },
                                        project_fn,
                                    )
                                } else {
                                    publication.commit_batch(&mut records, project_fn)
                                }
                            });
                            drop(records);
                            match commit_result {
                                Ok(_) => {
                                    for (s_idx, &batch_index) in
                                        survivor_indices[..survivor_count].iter().enumerate()
                                    {
                                        let outcome = match contexts[s_idx].take() {
                                            Some(PreparedContext::Block(owner, ctx)) => {
                                                ctx.record_access(&owner);
                                                Ok(Outcome::Complete)
                                            }
                                            Some(
                                                PreparedContext::Files(_)
                                                | PreparedContext::Manifest(_)
                                                | PreparedContext::TableKv(_),
                                            ) => Ok(Outcome::Complete),
                                            Some(PreparedContext::Put(mut ctx)) => ctx
                                                .take_object()
                                                .map(|object| Outcome::Object(Box::new(object))),
                                            None => Err(Error::OutcomeUnknown(
                                                "missing committed survivor context".into(),
                                            )),
                                        };
                                        outcomes[batch_index] = Some(outcome);
                                    }
                                }
                                Err(error) => {
                                    for &batch_index in &survivor_indices[..survivor_count] {
                                        outcomes[batch_index] =
                                            Some(Err(replicate_batch_error(&error)));
                                    }
                                }
                            }
                        } else if survivor_count != 0 {
                            let fence_error = publication.healthy().err().unwrap_or_else(|| {
                                Error::OutcomeUnknown("approval publication is fenced".into())
                            });
                            for &batch_index in &survivor_indices[..survivor_count] {
                                outcomes[batch_index] =
                                    Some(Err(replicate_batch_error(&fence_error)));
                            }
                        }

                        let mut batch_outcomes = BatchOutcomes::new();
                        for idx in 0..count {
                            let Some(receipt) = receipts[idx] else {
                                continue;
                            };
                            let outcome = outcomes[idx].take().unwrap_or_else(|| {
                                Err(Error::OutcomeUnknown(
                                    "approval batch item did not settle".into(),
                                ))
                            });
                            batch_outcomes.push((receipt, outcome));
                        }
                        batch_outcomes
                    }
                }
            })
        }));
        let result = match result {
            Ok(Ok(Some(outcomes))) => {
                let settled = outcomes.len();
                let mut uncertain = false;
                for (idx, (_, outcome)) in outcomes.into_iter().enumerate() {
                    uncertain |= matches!(outcome, Err(Error::OutcomeUnknown(_)));
                    if let Some(reply) = replies[idx].take() {
                        let _ = reply.sender.send(outcome);
                    }
                }
                if uncertain {
                    self.reject_fenced();
                } else {
                    self.maybe_notify_checkpoint();
                }
                return Ok(settled);
            }
            Ok(Ok(None)) => {
                self.maybe_notify_checkpoint();
                return Ok(0);
            }
            Ok(Err(error)) => error,
            Err(panic) => {
                self.reject_fenced();
                resume_unwind(panic);
            }
        };
        self.reject_fenced();
        Err(result)
    }

    fn reject_fenced(&self) {
        self.bound.shared.executor.reject_undispatched(|job| {
            let _ = job.reply.sender.send(Err(Error::Conflict(
                "request did not reach approval before its Store was fenced".into(),
            )));
        });
        self.notify_checkpoint();
    }
}

fn replicate_batch_error(error: &Error) -> Error {
    match error {
        Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message.clone()),
        Error::Conflict(message) => Error::Conflict(message.clone()),
        Error::ResourceExhausted(message) => Error::ResourceExhausted(message.clone()),
        Error::Corruption(message) => Error::Corruption(message.clone()),
        Error::InvalidArgument(message) => Error::InvalidArgument(message),
        Error::NotFound => Error::NotFound,
        Error::Unauthorized => Error::Unauthorized,
        Error::Io(io_err) => Error::Io(std::io::Error::new(io_err.kind(), io_err.to_string())),
        other => Error::OutcomeUnknown(other.to_string()),
    }
}
