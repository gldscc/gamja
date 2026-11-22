use super::{
    Journal, RECYCLE_BYTES, corrupt,
    entry::{self, Descriptor, Entry},
};
use metadata::NativeCheckpointObservation;
use model::{DatasetId, Error, ObjectReference, Result};
use std::{
    cell::Cell,
    sync::{TryLockError, atomic::Ordering},
    time::{Duration, Instant},
};
use volume::budget::WriteCost;

const BATCH_OBJECTS: usize = 8;

#[derive(Clone, Copy)]
pub(crate) struct JointFiles<'a> {
    pub(crate) cost: WriteCost,
    pub(crate) selection: ObjectCheckpointSelection,
    pub(crate) stage:
        &'a dyn for<'tx> Fn(volume::Transaction<'tx>) -> Result<volume::Transaction<'tx>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectCheckpointSelection {
    Prefix,
    WholeBatch,
}

struct CheckpointProbe {
    dispatch_ns: u64,
    descriptor_start_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointReadiness {
    Legacy,
    Empty,
    Partial,
    Full,
}

fn select(available: [&[Entry]; 2], limit: usize) -> [usize; 2] {
    let mut prefix = [0; 2];
    let mut unused = limit;
    loop {
        let mut moved = false;
        for (entries, count) in available.iter().zip(&mut prefix) {
            if let Some(next) = entries.get(*count) {
                let group = if next.last { 1 } else { 2 };
                if group <= unused {
                    *count += group;
                    unused -= group;
                    moved = true;
                }
            }
        }
        if !moved {
            return prefix;
        }
    }
}

impl Journal {
    pub(crate) fn checkpoint_readiness(&self) -> Result<CheckpointReadiness> {
        if !self.logs[0].shard.is_segmented() {
            return Ok(CheckpointReadiness::Legacy);
        }
        let mut entries = 0;
        for log in &self.logs {
            entries += log.entries()?.len();
        }
        Ok(if entries >= BATCH_OBJECTS {
            CheckpointReadiness::Full
        } else if entries == 0 {
            CheckpointReadiness::Empty
        } else {
            CheckpointReadiness::Partial
        })
    }

    /// Collect complete approved records across both shards, then project one COW root.
    pub(crate) fn checkpoint_step(&self) -> Result<usize> {
        self.checkpoint_step_observed(None)
    }

    pub(crate) fn checkpoint_step_observed(&self, dispatch_ns: Option<u64>) -> Result<usize> {
        self.checkpoint_step_inner(None, dispatch_ns)
    }

    /// A clean refusal leaves both participants untouched.
    pub(crate) fn checkpoint_step_with_files(
        &self,
        files: JointFiles<'_>,
        dispatch_ns: Option<u64>,
    ) -> Result<(usize, bool)> {
        let objects = self.checkpoint_step_inner(Some(files), dispatch_ns)?;
        Ok((objects, objects != 0))
    }

    fn checkpoint_step_inner(
        &self,
        files: Option<JointFiles<'_>>,
        dispatch_ns: Option<u64>,
    ) -> Result<usize> {
        let direct = self.logs[0].shard.is_segmented();
        if files.is_some() && !direct {
            return Ok(0);
        }
        let _projector = if files.is_some() {
            match self.projector.try_lock() {
                Ok(projector) => projector,
                Err(TryLockError::WouldBlock) => return Ok(0),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(corrupt("Native S3 projector lock poisoned"));
                }
            }
        } else {
            self.projector
                .lock()
                .map_err(|_| corrupt("Native S3 projector lock poisoned"))?
        };
        let probe = direct && files.is_none() && model::io::trace::joint_cow_probe_enabled();
        let maximum = if direct { BATCH_OBJECTS } else { 2 };
        let whole_batch =
            files.is_some_and(|files| files.selection == ObjectCheckpointSelection::WholeBatch);
        let mut _memory = None;
        let mut available = [Vec::new(), Vec::new()];
        for (log, output) in self.logs.iter().zip(&mut available) {
            let pending = log.entries()?;
            if pending.is_empty()
                && !direct
                && log.shard.committed_payload_tail() >= RECYCLE_BYTES
                && log.readers.load(Ordering::Acquire) == 0
            {
                log.shard.recycle_redo()?;
                log.changed.notify_all();
            }
            if pending.is_empty() {
                continue;
            }
            if whole_batch && pending.len() > maximum {
                return Ok(0);
            }
            if _memory.is_none() {
                _memory = Some(
                    self.store
                        .reserve_memory(2 * maximum * size_of::<Entry>() + 1024)?,
                );
            }
            output.extend(pending.iter().take(maximum).copied());
            if output.last().is_some_and(|entry| !entry.last) {
                if whole_batch {
                    return Ok(0);
                }
                output.pop();
            }
        }
        let minimum = if whole_batch {
            available.iter().map(Vec::len).sum()
        } else {
            available
                .iter()
                .filter_map(|entries| entries.first())
                .map(|entry| if entry.last { 1 } else { 2 })
                .min()
                .unwrap_or_default()
        };
        if minimum == 0 || minimum > maximum {
            return Ok(0);
        }

        let mut limit = if whole_batch { minimum } else { maximum };
        let (prefix, phases) = loop {
            let mut prefix = select(available.each_ref().map(Vec::as_slice), limit);
            let proposed = [&available[0][..prefix[0]], &available[1][..prefix[1]]];
            let start = self.trace.then(Instant::now);
            let attempt = (|| {
                let probe = probe.then(|| CheckpointProbe {
                    dispatch_ns: dispatch_ns.unwrap_or_default(),
                    descriptor_start_ns: model::io::trace::monotonic_ns(),
                });
                let descriptors = self.describe_checkpoint(proposed)?;
                if direct && (files.is_some() || prefix.iter().sum::<usize>() > minimum) {
                    let reserve = files.map(|files| files.cost).unwrap_or_default();
                    let Some(selected) = self.fit_checkpoint(
                        proposed,
                        &descriptors,
                        minimum,
                        reserve,
                        files.is_some(),
                    )?
                    else {
                        return Ok(None);
                    };
                    prefix = selected;
                }
                let entries = [&available[0][..prefix[0]], &available[1][..prefix[1]]];
                self.project(entries, descriptors, start, probe, files)
                    .map(Some)
            })();
            match attempt {
                Ok(Some(phases)) => break (prefix, phases),
                Ok(None) => return Ok(0),
                Err(error @ (Error::ResourceExhausted(_) | Error::Conflict(_)))
                    if files.is_none() && prefix.iter().sum::<usize>() > minimum =>
                {
                    if self.trace {
                        eprintln!(
                            "s3_journal checkpoint_retry count={} error={error}",
                            prefix.iter().sum::<usize>()
                        );
                    }
                    limit = prefix.iter().sum::<usize>().div_ceil(2).max(minimum);
                }
                Err(e) => return Err(e),
            }
        };
        let mut backlog = 0;
        for (log, count) in self.logs.iter().zip(prefix) {
            let mut pending = log
                .entries()
                .map_err(|error| joint_commit_error(error, files.is_some()))?;
            pending.drain(..count);
            backlog += pending.len();
            if count != 0 {
                log.changed.notify_all();
            }
        }
        let done = prefix.iter().sum();
        if let Some((load, commit)) = phases {
            eprintln!(
                "s3_journal checkpoint count={} backlog={} load_us={} cow_us={}",
                done,
                backlog,
                load.as_micros(),
                commit.as_micros()
            );
        }
        Ok(done)
    }

    pub(super) fn describe_checkpoint(
        &self,
        entries: [&[Entry]; 2],
    ) -> Result<[Vec<Descriptor>; 2]> {
        let mut descriptors = entries.map(|list| Vec::with_capacity(list.len()));
        for ((log, list), descriptors) in self.logs.iter().zip(entries).zip(&mut descriptors) {
            let mut entries = list.iter();
            while let Some(entry) = entries.next() {
                if entry.is_inline() && !entry.last {
                    let second = entries
                        .next()
                        .ok_or_else(|| corrupt("inline Native S3 checkpoint pair is incomplete"))?;
                    descriptors.extend(entry.describe_inline_pair(
                        second,
                        &log.shard,
                        &self.store,
                    )?);
                } else {
                    descriptors.push(entry.describe(&log.shard, &self.store)?);
                }
            }
        }
        Ok(descriptors)
    }

    fn fit_checkpoint(
        &self,
        entries: [&[Entry]; 2],
        descriptors: &[Vec<Descriptor>; 2],
        minimum: usize,
        reserve: WriteCost,
        require_reserve: bool,
    ) -> Result<Option<[usize; 2]>> {
        let mut tables = WriteCost::default();
        let mut costs = descriptors
            .each_ref()
            .map(|items| Vec::with_capacity(items.len()));
        for (items, costs) in descriptors.iter().zip(&mut costs) {
            for item in items {
                let ObjectReference::Blob(receipt) = &item.object.reference else {
                    return Err(corrupt("Native S3 checkpoint receipt is not a Blob"));
                };
                let (registry, namespace) = self.metadata.checkpoint_object_cost(&item.object)?;
                tables = registry;
                costs.push((
                    item.object.dataset_id,
                    item.frames.len(),
                    namespace + crate::blob::journal::checkpoint_cost(receipt, &item.frames),
                ));
            }
        }
        let proposed = entries.iter().map(|items| items.len()).sum::<usize>();
        let budget = self.store.limits().write_limit();
        let mut s3_only = None;
        for max in (minimum..=proposed).rev() {
            let prefix = select(entries, max);
            let mut datasets: [Option<DatasetId>; BATCH_OBJECTS] = [None; BATCH_OBJECTS];
            let mut used_datasets = 0;
            let mut cost = tables;
            let mut chunks = 0;
            for ((log, list), count) in self.logs.iter().zip(&costs).zip(prefix) {
                if count != 0 {
                    cost = cost + log.shard.checkpoint_cost();
                }
                for &(dataset, frames, object_cost) in &list[..count] {
                    chunks += frames;
                    cost = cost + object_cost;
                    if !datasets[..used_datasets].contains(&Some(dataset)) {
                        datasets[used_datasets] = Some(dataset);
                        used_datasets += 1;
                        cost = cost + crate::blob::journal::checkpoint_counter_cost(dataset);
                    }
                }
            }
            if chunks <= crate::blob::MAX_ATOMIC_CHUNKS && cost.fits(budget) {
                s3_only.get_or_insert(prefix);
                if !(cost + reserve).fits(budget) {
                    continue;
                }
                if self.trace && prefix.iter().sum::<usize>() != proposed {
                    eprintln!(
                        "s3_journal checkpoint_plan proposed={} selected={} operations={} bytes={}",
                        proposed,
                        prefix.iter().sum::<usize>(),
                        cost.operations,
                        cost.bytes
                    );
                }
                return Ok(Some(prefix));
            }
        }
        // A conservative estimate includes locators already present in the live root.
        Ok((!require_reserve).then(|| s3_only.unwrap_or_else(|| select(entries, minimum))))
    }

    fn project(
        &self,
        entries: [&[Entry]; 2],
        descriptors: [Vec<Descriptor>; 2],
        start: Option<Instant>,
        probe: Option<CheckpointProbe>,
        files: Option<JointFiles<'_>>,
    ) -> Result<Option<(Duration, Duration)>> {
        let count = entries.iter().map(|entries| entries.len()).sum();
        let mut encoded = Vec::with_capacity(count);
        let mut objects = Vec::with_capacity(count);
        let mut operations = Vec::with_capacity(count);
        for ((log, list), descriptors) in self.logs.iter().zip(entries).zip(descriptors) {
            for (entry, descriptor) in list.iter().zip(descriptors) {
                let entry::Descriptor {
                    object,
                    frames,
                    memory,
                } = descriptor;
                let ObjectReference::Blob(receipt) = &object.reference else {
                    return Err(corrupt("Native S3 checkpoint receipt is not a Blob"));
                };
                let address = |offset, bytes| entry.address(&log.shard, offset, bytes);
                let direct = log
                    .shard
                    .is_segmented()
                    .then_some(&address as &dyn Fn(u64, usize) -> Result<volume::Address>);
                encoded.push(self.blob.restore_encoded(
                    receipt,
                    &frames,
                    |offset, bytes| entry.fetch(&log.shard, offset, bytes),
                    direct,
                )?);
                operations.push(receipt.operation_id);
                objects.push((object, memory));
            }
        }
        let load = start.map(|start| start.elapsed());
        let committing = self.trace.then(Instant::now);
        let descriptions: Vec<_> = objects.iter().map(|(object, _memory)| object).collect();
        let plans: Vec<_> = encoded.iter().collect();
        let descriptor_ready_ns = probe.is_some().then(model::io::trace::monotonic_ns);
        let ready_ns = Cell::new(0);
        let observation = Cell::new(NativeCheckpointObservation::default());
        let joint_committed = Cell::new(false);
        let materialize = |cut: &dyn Fn(&mut volume::Transaction<'_>) -> Result<()>| {
            let prepare = |tx: &mut volume::Transaction<'_>| {
                self.blob
                    .prepare_named_encoded_in(tx, &plans, Some(&operations))
            };
            if let Some(files) = files {
                self.metadata.checkpoint_native_objects_with_files(
                    self.store.id(),
                    &descriptions,
                    prepare,
                    cut,
                    files.stage,
                )?;
                joint_committed.set(true);
                return Ok(());
            }
            let mut sample = NativeCheckpointObservation::default();
            if probe.is_some() {
                ready_ns.set(model::io::trace::monotonic_ns());
            }
            let result = self.metadata.checkpoint_native_objects(
                self.store.id(),
                &descriptions,
                prepare,
                cut,
                probe.is_some().then_some(&mut sample),
            );
            if probe.is_some() {
                observation.set(sample);
            }
            result
        };
        let cuts = entries.map(|entries| {
            entries
                .first()
                .zip(entries.last())
                .map(|(first, last)| (first.approved, last.approved))
        });
        let result = match cuts {
            [Some((first, last)), Some((other_first, other_last))] => {
                self.logs[0].shard.checkpoint_prefix(first, last, |left| {
                    self.logs[1]
                        .shard
                        .checkpoint_prefix(other_first, other_last, |right| {
                            materialize(&|tx| {
                                left(tx)?;
                                right(tx)
                            })
                        })
                })
            }
            [Some((first, last)), None] => {
                self.logs[0]
                    .shard
                    .checkpoint_prefix(first, last, materialize)
            }
            [None, Some((first, last))] => {
                self.logs[1]
                    .shard
                    .checkpoint_prefix(first, last, materialize)
            }
            [None, None] => Err(corrupt("empty Native S3 checkpoint selection")),
        };
        if let (Some(probe), Some(descriptor_ready_ns)) = (probe, descriptor_ready_ns)
            && ready_ns.get() != 0
        {
            let done_ns = model::io::trace::monotonic_ns();
            let sample = observation.into_inner();
            let (cost, limit) = sample.budget.unwrap_or_default();
            let [(left_first, left_last), (right_first, right_last)] = cuts
                .map(|cut| cut.map_or((0, 0), |(first, last)| (first.sequence(), last.sequence())));
            let ready_ns = ready_ns.get();
            eprintln!(
                "s3_checkpoint_probe pid={} store={:032x} left_first={left_first} left_last={left_last} right_first={right_first} right_last={right_last} objects={count} ready_ns={ready_ns} writer_ns={} commit_ns={} done_ns={done_ns} operations={} bytes={} max_operations={} max_bytes={} ok={} dispatch_ns={} descriptor_start_ns={} descriptor_ready_ns={descriptor_ready_ns}",
                std::process::id(),
                u128::from_be_bytes(self.store.id()),
                sample.writer_ns,
                sample.commit_ns,
                cost.operations,
                cost.bytes,
                limit.operations,
                limit.bytes,
                u8::from(result.is_ok()),
                probe.dispatch_ns,
                probe.descriptor_start_ns,
            );
        }
        result.map_err(|error| joint_commit_error(error, joint_committed.get()))?;
        Ok(load.zip(committing.map(|mark| mark.elapsed())))
    }

    pub(crate) fn has_pending(&self) -> Result<bool> {
        for log in &self.logs {
            if !log.entries()?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn recycle(&self) -> Result<()> {
        for log in &self.logs {
            let _pending = log.entries()?;
            if !log.shard.is_segmented() && log.readers.load(Ordering::Acquire) == 0 {
                log.shard.recycle_redo()?;
            }
        }
        Ok(())
    }
}

fn joint_commit_error(error: Error, committed: bool) -> Error {
    if committed && !matches!(error, Error::OutcomeUnknown(_)) {
        Error::OutcomeUnknown(format!(
            "joint Files and S3 root committed before journal cleanup failed: {error}"
        ))
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ObjectCondition;
    use volume::Limits;

    #[test]
    fn joint_files_stages_only_in_the_committed_s3_cut() -> Result<()> {
        const FILE_KEY: &[u8] = b"joint-files-test";
        fn stage(mut tx: volume::Transaction<'_>) -> Result<volume::Transaction<'_>> {
            tx.put(FILE_KEY, b"files")?;
            Ok(tx)
        }

        let dir = tempfile::tempdir()?;
        let pool =
            crate::Pool::create_image(dir.path().join("pool"), 256 << 20, Limits::default())?;
        let store = pool.raw_store();
        let journal = Journal::open(
            &dir.path().join("journal"),
            true,
            true,
            store.clone(),
            pool.metadata(),
            pool.blob(),
            pool.objects(),
        )?;
        let participant = JointFiles {
            cost: WriteCost {
                operations: 1,
                bytes: 1024,
            },
            selection: ObjectCheckpointSelection::Prefix,
            stage: &stage,
        };
        assert_eq!(
            journal.checkpoint_step_with_files(participant, None)?,
            (0, false)
        );
        let dataset = DatasetId(7);
        journal.put(dataset, "one", b"one", ObjectCondition::Any, &[])?;
        journal.put(dataset, "two", b"two", ObjectCondition::Any, &[])?;
        let pending = journal.lane_progress().map(Option::unwrap);
        assert_eq!(
            pending
                .iter()
                .map(|lane| lane.pending_objects)
                .sum::<usize>(),
            2
        );
        assert!(
            pending
                .iter()
                .all(|lane| lane.checkpointed_proof_sequence == 0)
        );
        let held_lane = journal.logs[0].entries()?;
        assert_eq!(journal.lane_progress(), [None, Some(pending[1])]);
        drop(held_lane);
        let generation = store.generation()?;
        let cannot_fit = JointFiles {
            cost: store.limits().write_limit(),
            ..participant
        };
        assert_eq!(
            journal.checkpoint_step_with_files(cannot_fit, None)?,
            (0, false)
        );
        assert_eq!(store.generation()?, generation);

        let calls = Cell::new(0);
        let rejected = JointFiles {
            stage: &|mut tx| {
                calls.set(calls.get() + 1);
                tx.put(FILE_KEY, b"aborted")?;
                Err(Error::Conflict("joint Files staging failed".into()))
            },
            ..participant
        };
        assert!(matches!(
            journal.checkpoint_step_with_files(rejected, None),
            Err(Error::Conflict(message)) if message == "joint Files staging failed"
        ));
        assert_eq!(calls.get(), 1);
        assert_eq!(store.generation()?, generation);
        assert!(store.get(FILE_KEY)?.is_none());
        assert!(journal.has_pending()?);

        assert_eq!(
            journal.checkpoint_step_with_files(participant, None)?,
            (2, true)
        );
        assert_eq!(store.generation()?, generation + 1);
        assert_eq!(store.get(FILE_KEY)?.as_deref(), Some(b"files".as_slice()));
        assert!(!journal.has_pending()?);
        let settled = journal.lane_progress().map(Option::unwrap);
        for (before, after) in pending.into_iter().zip(settled) {
            assert_eq!(after.durable_proof_sequence, before.durable_proof_sequence);
            assert_eq!(
                after.checkpointed_proof_sequence,
                after.durable_proof_sequence
            );
            assert_eq!(after.pending_objects, 0);
        }
        Ok(())
    }

    #[test]
    fn projection_fits_complete_records_before_opening_the_writer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = crate::Pool::create_image(
            dir.path().join("pool"),
            256 << 20,
            Limits {
                max_write_operations: 480,
                ..Limits::default()
            },
        )?;
        let journal = Journal::open(
            &dir.path().join("journal"),
            true,
            true,
            pool.raw_store(),
            pool.metadata(),
            pool.blob(),
            pool.objects(),
        )?;
        let dataset = DatasetId(7);
        let mut body = vec![0; 1 << 20];
        for index in 0u8..8 {
            blake3::Hasher::new()
                .update(&[index])
                .finalize_xof()
                .fill(&mut body);
            journal.put(
                dataset,
                &format!("budget-{index}"),
                &body,
                ObjectCondition::Any,
                &[],
            )?;
        }
        let mut available = [Vec::new(), Vec::new()];
        for (log, list) in journal.logs.iter().zip(&mut available) {
            list.extend(log.entries()?.iter().copied());
        }
        let entries = available.each_ref().map(Vec::as_slice);
        let descriptors = journal.describe_checkpoint(entries)?;
        let planned = journal
            .fit_checkpoint(entries, &descriptors, 1, WriteCost::default(), false)?
            .unwrap()
            .iter()
            .sum::<usize>();
        assert!((5..8).contains(&planned), "planned {planned} objects");
        let generation = pool.raw_store().generation()?;
        let joint = journal.checkpoint_step_with_files(
            JointFiles {
                cost: WriteCost::default(),
                selection: ObjectCheckpointSelection::WholeBatch,
                stage: &|_| panic!("an over-budget whole batch must refuse before staging"),
            },
            None,
        )?;
        assert_eq!(joint, (0, false));
        assert_eq!(pool.raw_store().generation()?, generation);
        assert!(matches!(
            journal.project(entries, descriptors, None, None, None),
            Err(Error::ResourceExhausted(message)) if message.contains("operation limit")
        ));
        assert_eq!(pool.raw_store().generation()?, generation);
        assert_eq!(journal.checkpoint_step()?, planned);
        assert_eq!(journal.checkpoint_step()?, 8 - planned);
        assert_eq!(journal.checkpoint_step()?, 0);
        Ok(())
    }
}
