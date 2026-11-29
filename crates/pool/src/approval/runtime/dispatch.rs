//! Group-commit batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

use super::{Action, Control, Job, Outcome, QuorumMode, Reply, Runtime};
use crate::{
    block, files_approval as files, object_approval as s3, replication::QuorumCoordinator,
};
use bytes::Bytes;
use contracts::{
    block::BlockAdmin,
    replication::{AuthorityTerm, ReplicatedEntry},
};
use model::{
    ChunkId, Error, Result,
    io::{self, Class, trace},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    time::Duration,
};
use volume::journal::{
    PublishedRecord, Record,
    approval::{
        BatchItems, BatchOutcomes, BatchPublication, BatchRecord, Decision, MAX_BATCH, Payload,
        Receipt, Work,
    },
};

enum PreparedStage {
    Block(block::approval::PreparedStage),
    Files(Box<files::PreparedStage>),
    Put(Box<s3::PreparedStage>),
    Manifest(Box<crate::replication::ManifestPreparedStage>),
    TableKv(Box<crate::approval::table_kv::TableKvPreparedStage>),
}

impl PreparedStage {
    fn build_batch_record<'s, 'f>(
        &'s mut self,
        batch_index: usize,
        frame_buf: &'f mut [&'s [u8]; crate::blob::journal::MAX_FRAMES],
    ) -> BatchRecord<'f>
    where
        's: 'f,
    {
        match self {
            Self::Block(stage) => {
                let (epoch, encoded, body) = stage.batch_parts();
                let frames = optional_single_frame(body, frame_buf);
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames,
                }
            }
            Self::Files(stage) => {
                let (epoch, encoded, body) = stage.batch_parts();
                frame_buf[0] = body;
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames: &frame_buf[..1],
                }
            }
            Self::Put(stage) => {
                let (epoch, encoded, descriptor, frames_iter) = stage.batch_parts();
                let mut frame_count = 0usize;
                for frame in frames_iter {
                    frame_buf[frame_count] = frame;
                    frame_count += 1;
                }
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor,
                    frames: &frame_buf[..frame_count],
                }
            }
            Self::Manifest(stage) => {
                let (epoch, encoded, payload) = stage.batch_parts();
                let frames = optional_single_frame(payload, frame_buf);
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames,
                }
            }
            Self::TableKv(stage) => {
                let (epoch, encoded, payload) = stage.batch_parts();
                frame_buf[0] = payload;
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames: &frame_buf[..1],
                }
            }
        }
    }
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

enum BatchQuorum<G> {
    Standalone,
    Primary {
        coord: Arc<QuorumCoordinator>,
        term: AuthorityTerm,
        _guard: G,
    },
}

struct PreparedMutations {
    count: usize,
    receipts: [Option<Receipt>; MAX_BATCH],
    outcomes: [Option<Result<Outcome>>; MAX_BATCH],
    stages: [Option<PreparedStage>; MAX_BATCH],
    contexts: [Option<PreparedContext>; MAX_BATCH],
    survivor_indices: [usize; MAX_BATCH],
    survivor_count: usize,
    batch_class: Class,
}

type DispatchWorkResult = std::thread::Result<Result<Option<BatchOutcomes<Outcome>>>>;

impl Runtime {
    /// Completes 1 barrier or 1..=MAX_BATCH mutually non-conflicting mutations on one lane
    /// (Group Commit). All client responses are sent only after footprints and the lane have
    /// been released, so follow-on requests immediately observe the new view.
    /// Returns the number of settled commands (0 if timed out or closed and idle).
    pub fn dispatch_batch(&self, wait: Duration) -> Result<usize> {
        let executor = &self.bound.shared.executor;
        let mut replies: [Option<Reply>; MAX_BATCH] = std::array::from_fn(|_| None);
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| self.execute_work(work, &mut replies))
        }));
        self.finish_dispatch(result, &mut replies)
    }

    fn execute_work(
        &self,
        work: Work<'_, Job>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        match work {
            Work::Barrier(receipt, job) => self.dispatch_barrier(receipt, job, replies),
            Work::Mutations(items, publication) => {
                self.dispatch_mutations(items, publication, replies)
            }
        }
    }

    fn dispatch_barrier(
        &self,
        receipt: Receipt,
        job: Job,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        replies[0] = Some(job.reply);
        drop(job.queued);
        let outcome = io::with_class(job.action.class(), || {
            trace::with_trace(job.trace, || self.execute_barrier_action(job.action))
        });
        BatchOutcomes::single((receipt, outcome))
    }

    fn execute_barrier_action(&self, action: Action) -> Result<Outcome> {
        let shared = &self.bound.shared;
        self.require_writable()?;
        match action {
            Action::Flush(owner, access) => {
                block::approval::validate_barrier(&owner, &shared.block, access)?;
                Ok(Outcome::Complete)
            }
            Action::FileCommit(files, inode, offset, count) => {
                files::validate_commit(&files, inode, offset, count)?;
                Ok(Outcome::Complete)
            }
            Action::Control(owner, volume, epoch, control) => {
                match control {
                    Control::Create(bytes) => owner.create(volume, epoch, bytes)?,
                    Control::Grant(attachment) => owner.grant(volume, epoch, attachment)?,
                    Control::Revoke(attachment) => owner.revoke(volume, epoch, attachment)?,
                    Control::Delete => {
                        self.settle_pending(|| {
                            shared.block.has_pending_volume(owner.shard(), volume)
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
    }

    fn dispatch_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        // Pre-write Tier 1 authority check BEFORE assigning lane sequences or disk I/O.
        let active_quorum = match self.acquire_batch_quorum(&publication) {
            Ok(quorum) => quorum,
            Err(error) => return fail_all_mutations(items, replies, &error),
        };

        // Phase 1: per-item protocol pre-checks & validate_epoch BEFORE
        // assigning contiguous lane sequences or issuing disk I/O.
        let mut prepared = self.prepare_mutations(items, &publication, replies);

        // Phase 2: single lane group commit + projection for all survivors.
        self.commit_and_project_mutations(&mut prepared, publication, active_quorum);

        collect_batch_outcomes(&mut prepared)
    }

    fn acquire_batch_quorum(
        &self,
        publication: &BatchPublication<'_>,
    ) -> Result<BatchQuorum<impl Drop + use<>>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => {
                let (term, guard) = coord.begin_batch_guard()?;
                Ok(BatchQuorum::Primary {
                    coord,
                    term,
                    _guard: guard,
                })
            }
            Ok(QuorumMode::Follower) => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            Ok(QuorumMode::Standalone) => Ok(BatchQuorum::Standalone),
            Err(error) => {
                publication.fence();
                Err(error)
            }
        }
    }

    fn prepare_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: &BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> PreparedMutations {
        let mut prepared = PreparedMutations {
            count: items.len(),
            receipts: [None; MAX_BATCH],
            outcomes: std::array::from_fn(|_| None),
            stages: std::array::from_fn(|_| None),
            contexts: std::array::from_fn(|_| None),
            survivor_indices: [0usize; MAX_BATCH],
            survivor_count: 0,
            batch_class: Class::Block,
        };

        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            prepared.receipts[idx] = Some(receipt);
            replies[idx] = Some(job.reply);
            drop(job.queued);
            let class = job.action.class();
            let result = io::with_class(class, || {
                trace::with_trace(job.trace, || {
                    self.prepare_mutation_action(job.action, publication, prepared.survivor_count)
                })
            });
            match result {
                Ok((stage, ctx)) => {
                    let s_idx = prepared.survivor_count;
                    if s_idx == 0 {
                        prepared.batch_class = class;
                    }
                    prepared.stages[s_idx] = Some(stage);
                    prepared.contexts[s_idx] = Some(ctx);
                    prepared.survivor_indices[s_idx] = idx;
                    prepared.survivor_count += 1;
                }
                Err(error) => {
                    if matches!(error, Error::OutcomeUnknown(_)) {
                        publication.fence();
                    }
                    prepared.outcomes[idx] = Some(Err(error));
                }
            }
        }

        prepared
    }

    fn prepare_mutation_action(
        &self,
        action: Action,
        publication: &BatchPublication<'_>,
        survivor_count: usize,
    ) -> Result<(PreparedStage, PreparedContext)> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        match action {
            Action::Block(owner, mutation) => mutation
                .prepare_batch(&owner, &shared.block, publication)
                .map(|(stage, ctx)| {
                    (
                        PreparedStage::Block(stage),
                        PreparedContext::Block(owner, ctx),
                    )
                }),
            Action::Files(files, mutation, check, allow_fallback) => mutation
                .prepare_batch_with_fallback(
                    pool,
                    &files,
                    &shared.files,
                    publication,
                    check,
                    allow_fallback,
                )
                .map(|(stage, ctx)| {
                    (
                        PreparedStage::Files(Box::new(stage)),
                        PreparedContext::Files(ctx),
                    )
                }),
            Action::Put(mutation, epoch) => mutation
                .prepare_batch(pool, &shared.objects, publication, survivor_count, epoch)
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
                crate::approval::table_kv::prepare_batch(&pool.store, table_id, encoded_ops).map(
                    |(stage, ctx)| {
                        (
                            PreparedStage::TableKv(Box::new(stage)),
                            PreparedContext::TableKv(ctx),
                        )
                    },
                )
            }
            _ => Err(Error::Corruption(
                "approval command and reservation differ".into(),
            )),
        }
    }

    fn commit_and_project_mutations<G>(
        &self,
        prepared: &mut PreparedMutations,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
    ) {
        if prepared.survivor_count == 0 {
            return;
        }
        if let Err(fence_error) = publication.healthy() {
            fail_survivors(prepared, &fence_error);
            return;
        }

        let mut frame_storage: [[&[u8]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH] =
            [[&[]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH];
        let mut records = build_batch_records(
            &mut prepared.stages[..prepared.survivor_count],
            &prepared.survivor_indices[..prepared.survivor_count],
            &mut frame_storage[..prepared.survivor_count],
        );

        let commit_result = io::with_class(prepared.batch_class, || {
            self.execute_batch_commit(
                publication,
                active_quorum,
                &mut records,
                &mut prepared.contexts,
            )
        });
        drop(records);

        match commit_result {
            Ok(_) => finalize_committed_survivors(prepared),
            Err(error) => fail_survivors(prepared, &error),
        }
    }

    fn execute_batch_commit<G>(
        &self,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
        records: &mut [BatchRecord<'_>],
        contexts: &mut [Option<PreparedContext>; MAX_BATCH],
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let project_fn = |s_idx: usize, payload: Payload<'_>, record: &Record| {
            self.project_survivor(contexts, s_idx, payload, record)
        };
        match active_quorum {
            BatchQuorum::Primary {
                coord,
                term,
                _guard: _quorum_guard,
            } => self.commit_replicated_batch(publication, &coord, term, records, project_fn),
            BatchQuorum::Standalone => publication.commit_batch(records, project_fn),
        }
    }

    fn project_survivor(
        &self,
        contexts: &mut [Option<PreparedContext>; MAX_BATCH],
        s_idx: usize,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        let Some(ctx) = contexts[s_idx].as_mut() else {
            return Err(Error::OutcomeUnknown("missing survivor context".into()));
        };
        match ctx {
            PreparedContext::Block(_, ctx) => ctx.project(&shared.block, payload, record),
            PreparedContext::Files(ctx) => ctx.project(&shared.files, payload, record),
            PreparedContext::Put(ctx) => ctx.project(&shared.objects, payload, record),
            PreparedContext::Manifest(ctx) => ctx.project(&shared.manifests, payload, record),
            PreparedContext::TableKv(ctx) => ctx.project(&pool.store, payload, record),
        }
    }

    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        records: &mut [BatchRecord<'_>],
        project_fn: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        // Snapshot contiguous payloads for quorum wire fan-out ONLY
        // when Tier 1 replication is active (zero overhead when None).
        let payload_bytes = replicated_payload_bytes(records);
        let _repl_mem = self.bound.pool.store.reserve_memory(payload_bytes)?;
        let wire_payloads = build_wire_payloads(records);
        publication.commit_batch_replicated(
            term.get(),
            records,
            |_lane, published| replicate_published_entries(coord, published, wire_payloads),
            project_fn,
        )
    }

    fn finish_dispatch(
        &self,
        result: DispatchWorkResult,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> Result<usize> {
        let error = match result {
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
        Err(error)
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

fn fail_all_mutations(
    items: BatchItems<(Receipt, Job)>,
    replies: &mut [Option<Reply>; MAX_BATCH],
    error: &Error,
) -> BatchOutcomes<Outcome> {
    let mut batch_outcomes = BatchOutcomes::new();
    for (idx, (receipt, job)) in items.into_iter().enumerate() {
        replies[idx] = Some(job.reply);
        drop(job.queued);
        batch_outcomes.push((receipt, Err(replicate_batch_error(error))));
    }
    batch_outcomes
}

fn optional_single_frame<'s, 'f>(
    slice: &'s [u8],
    frame_buf: &'f mut [&'s [u8]; crate::blob::journal::MAX_FRAMES],
) -> &'f [&'s [u8]]
where
    's: 'f,
{
    if slice.is_empty() {
        &[]
    } else {
        frame_buf[0] = slice;
        &frame_buf[..1]
    }
}

fn build_batch_records<'s, 'f>(
    stages: &'s mut [Option<PreparedStage>],
    survivor_indices: &[usize],
    frame_storage: &'f mut [[&'s [u8]; crate::blob::journal::MAX_FRAMES]],
) -> Vec<BatchRecord<'f>>
where
    's: 'f,
{
    let mut records = Vec::with_capacity(stages.len());
    for ((s_idx, stage_slot), frame_buf) in
        stages.iter_mut().enumerate().zip(frame_storage.iter_mut())
    {
        let batch_index = survivor_indices[s_idx];
        let Some(stage) = stage_slot.as_mut() else {
            continue;
        };
        records.push(stage.build_batch_record(batch_index, frame_buf));
    }
    records
}

fn replicated_payload_bytes(records: &[BatchRecord<'_>]) -> usize {
    let mut payload_bytes = 0usize;
    for rec in records {
        payload_bytes = payload_bytes.saturating_add(rec.descriptor.len());
        for frame in rec.frames {
            payload_bytes = payload_bytes.saturating_add(frame.len());
        }
    }
    payload_bytes
}

fn build_wire_payloads(records: &[BatchRecord<'_>]) -> Vec<Bytes> {
    let mut wire_payloads = Vec::with_capacity(records.len());
    for rec in records {
        let mut buf = Vec::with_capacity(
            rec.descriptor.len() + rec.frames.iter().map(|f| f.len()).sum::<usize>(),
        );
        buf.extend_from_slice(rec.descriptor);
        for frame in rec.frames {
            buf.extend_from_slice(frame);
        }
        wire_payloads.push(Bytes::from(buf));
    }
    wire_payloads
}

fn replicate_published_entries(
    coord: &QuorumCoordinator,
    published: &[PublishedRecord],
    wire_payloads: Vec<Bytes>,
) -> Result<()> {
    let mut entries = Vec::with_capacity(published.len());
    for (record, payload) in published.iter().zip(wire_payloads) {
        let decision = Decision::decode(record)?;
        let (origin_incarnation, origin_sequence) = decision
            .origin
            .ok_or_else(|| Error::Corruption("replicated decision missing origin".into()))?;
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
}

fn finalize_committed_survivors(prepared: &mut PreparedMutations) {
    for (s_idx, &batch_index) in prepared.survivor_indices[..prepared.survivor_count]
        .iter()
        .enumerate()
    {
        let outcome = match prepared.contexts[s_idx].take() {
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
        prepared.outcomes[batch_index] = Some(outcome);
    }
}

fn fail_survivors(prepared: &mut PreparedMutations, error: &Error) {
    for &batch_index in &prepared.survivor_indices[..prepared.survivor_count] {
        prepared.outcomes[batch_index] = Some(Err(replicate_batch_error(error)));
    }
}

fn collect_batch_outcomes(prepared: &mut PreparedMutations) -> BatchOutcomes<Outcome> {
    let mut batch_outcomes = BatchOutcomes::new();
    for idx in 0..prepared.count {
        let Some(receipt) = prepared.receipts[idx] else {
            continue;
        };
        let outcome = prepared.outcomes[idx].take().unwrap_or_else(|| {
            Err(Error::OutcomeUnknown(
                "approval batch item did not settle".into(),
            ))
        });
        batch_outcomes.push((receipt, outcome));
    }
    batch_outcomes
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
