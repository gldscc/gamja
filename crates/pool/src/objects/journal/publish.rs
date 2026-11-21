use super::entry::{DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash};
use super::{
    Journal, Log, RECORD_BOUND, RUN_BYTES, WAIT, check_condition, corrupt,
    ready::{Ready, Waiting, copy_publication_error},
};
use crate::blob::EncodedBlob;
use model::*;
use std::{
    collections::VecDeque,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use volume::journal::{Append, SLOTS};

#[derive(Clone, Copy)]
pub(super) struct Target<'a> {
    pub(super) key: &'a str,
    pub(super) condition: ObjectCondition,
    pub(super) metadata: &'a [u8],
    pub(super) hash: [u8; 32],
}

impl<'a> Target<'a> {
    pub(super) fn new(
        dataset: DatasetId,
        key: &'a str,
        condition: ObjectCondition,
        metadata: &'a [u8],
    ) -> Self {
        Self {
            key,
            condition,
            metadata,
            hash: key_hash(dataset, key),
        }
    }
}

pub(super) struct PreparedPublication {
    pub(super) object: ObjectInfo,
    pub(super) descriptor: Vec<u8>,
    pub(super) mutation: [u8; MUTATION_BYTES],
}

pub(super) fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 4096 {
        return Err(Error::InvalidArgument(
            "key must contain 1..=4096 UTF-8 bytes",
        ));
    }
    Ok(())
}

impl Journal {
    pub(super) fn put(
        &self,
        dataset: DatasetId,
        key: &str,
        bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.put_with(dataset, key, condition, metadata, || {
            self.blob.encode_small(dataset, bytes)
        })
    }

    pub(super) fn put_with(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        encode: impl FnOnce() -> Result<EncodedBlob>,
    ) -> Result<ObjectInfo> {
        validate_key(key)?;
        validate_application_metadata(metadata)?;
        let started = self.trace.then(Instant::now);
        let encoded = encode()?;
        self.publish_encoded(
            Target::new(dataset, key, condition, metadata),
            &encoded,
            started,
            None,
        )
    }

    pub(super) fn publish_encoded(
        &self,
        target: Target<'_>,
        encoded: &EncodedBlob,
        started: Option<Instant>,
        join: Option<&Ready>,
    ) -> Result<ObjectInfo> {
        validate_application_metadata(target.metadata)?;
        let _access = self.access()?;
        let bytes = encoded.logical_bytes();
        let log = &self.logs[Self::index(target.hash)];
        let _memory = self.store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let indexed = started.map(|_| Instant::now());
        let _publisher = log.publish()?;
        let mut pending = log.entries()?;
        let acquired = indexed.map(|_| Instant::now());
        let mut deadline = None;
        while pending.len() == SLOTS as usize
            || (!log.shard.is_segmented()
                && log.shard.committed_payload_tail() + RECORD_BOUND > RUN_BYTES)
        {
            self.wake();
            let remaining = deadline
                .get_or_insert_with(|| Instant::now() + WAIT)
                .saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "Native S3 journal checkpoint backpressure".into(),
                ));
            }
            pending = log
                .changed
                .wait_timeout(pending, remaining)
                .map_err(|_| corrupt("Native S3 journal backpressure lock poisoned"))?
                .0;
        }
        let ready = acquired.map(|_| Instant::now());
        let PreparedPublication {
            object,
            descriptor,
            mutation,
        } = self.prepare_publication(
            log,
            &pending,
            target,
            encoded,
            OperationId(log.shard.next_operation_id()?),
        )?;
        let mut inline = if self.inline_reuse.load(Ordering::Relaxed) {
            Entry::inline_mutation(target.hash, &descriptor)
        } else {
            None
        };
        let can_join = log.shard.is_segmented()
            && target.condition == ObjectCondition::Any
            && pending.len() <= SLOTS as usize - 2;
        drop(pending);
        let mut paired_mutation = None;
        let mut joined = None;
        let append_start = ready.map(|_| Instant::now());
        let mut append = if inline.is_some() {
            log.shard.append_proof_only()?
        } else if log.shard.is_segmented() {
            log.shard
                .append_frames_with_proof(&descriptor, encoded.payload_frames())?
        } else {
            log.shard
                .append_frames(&descriptor, encoded.payload_frames())?
        };
        if can_join
            && (inline.is_none() || self.inline_late_join.load(Ordering::Relaxed))
            && let Some(queue) = join
            && let Some(mut candidate) =
                queue.take_joinable(target.hash, inline.as_ref().map(|_| encoded.content_hash()))
        {
            let prepared = self.prepare_follower(
                log,
                &mut candidate,
                OperationId(append.operation_id_for_part(1)),
            );
            if let Ok((lease, part)) = prepared {
                let first_bytes = append.payload_bytes() as u32;
                let combined = if inline.is_some() {
                    match Entry::inline_pair_mutation([
                        (target.hash, &descriptor),
                        (candidate.target().hash, &part.descriptor),
                    ]) {
                        Some(mutation) => {
                            inline = Some(mutation);
                            Ok(true)
                        }
                        None => Ok(false),
                    }
                } else {
                    append.try_join_frames(&part.descriptor, candidate.encoded.payload_frames())
                };
                match combined {
                    Ok(true) => {
                        drop(candidate.slot.take());
                        if inline.is_none() {
                            paired_mutation =
                                Some(Entry::pair(mutation, part.mutation, first_bytes));
                        }
                        joined = Some((candidate, part.object, lease));
                    }
                    Ok(false) => queue.put_back(candidate),
                    Err(error) => {
                        let _ = candidate.reply.send(Err(copy_publication_error(&error)));
                        return Err(error);
                    }
                }
            } else {
                queue.put_back(candidate);
            }
        }
        let append_end = append_start.map(|_| Instant::now());
        let observed = |data: Duration, journal: Duration| {
            if let (Some(start), Some(index), Some(lock), Some(ready), Some(append), Some(end)) =
                (started, indexed, acquired, ready, append_start, append_end)
            {
                eprintln!(
                    "s3_journal put bytes={} encode_us={} shard_wait_us={} pressure_us={} descriptor_us={} append_us={} data_flush_us={} journal_flush_us={}",
                    bytes,
                    (index - start).as_micros(),
                    (lock - index).as_micros(),
                    (ready - lock).as_micros(),
                    (append - ready).as_micros(),
                    (end - append).as_micros(),
                    data.as_micros(),
                    journal.as_micros()
                );
            }
        };
        let result = self.commit_publication(
            log,
            append,
            inline
                .as_deref()
                .or_else(|| paired_mutation.as_ref().map(|pair| pair.as_slice()))
                .unwrap_or(mutation.as_slice()),
            self.trace
                .then_some(&observed as &dyn Fn(Duration, Duration)),
        );
        match result {
            Ok(()) => {
                if let Some((candidate, object, _lease)) = joined {
                    if self.trace {
                        let barriers = if inline.is_some() { 1 } else { 2 };
                        eprintln!("s3_journal publication count=2 barriers={barriers} late_join=1");
                    }
                    let _ = candidate.reply.send(Ok(object));
                }
            }
            Err(error) => {
                if let Some((candidate, _, _lease)) = joined {
                    let _ = candidate.reply.send(Err(copy_publication_error(&error)));
                }
                return Err(error);
            }
        }
        Ok(object)
    }

    fn prepare_follower(
        &self,
        log: &Log,
        candidate: &mut Waiting,
        operation: OperationId,
    ) -> Result<(volume::budget::MemoryLease, PreparedPublication)> {
        let lease = self.store.reserve_memory(DESCRIPTOR_MEMORY)?;
        self.blob.refresh_journal_encoded(&mut candidate.encoded)?;
        let pending = log.entries()?;
        let part = self.prepare_publication(
            log,
            &pending,
            candidate.target(),
            &candidate.encoded,
            operation,
        )?;
        Ok((lease, part))
    }
    pub(super) fn commit_publication(
        &self,
        log: &Log,
        append: Append<'_>,
        mutation: &[u8],
        observe: Option<&dyn Fn(Duration, Duration)>,
    ) -> Result<()> {
        let probe = model::io::trace::joint_cow_probe_enabled() && log.shard.is_segmented();
        let mut approved = None;
        append.publish_projecting(mutation, observe, |record| {
            let entries = Entry::decode(record)?;
            let mut pending = log.entries()?;
            pending.extend(entries.into_iter().flatten());
            if entries[0].is_some_and(|entry| entry.is_inline()) {
                self.inline_reuse_objects
                    .fetch_add(1 + u64::from(entries[1].is_some()), Ordering::Relaxed);
                self.inline_reuse_proofs.fetch_add(1, Ordering::Relaxed);
            }
            if probe && let Some(first) = entries[0] {
                approved = Some((
                    Self::index(first.key_hash),
                    record.sequence(),
                    1 + usize::from(entries[1].is_some()),
                    model::io::trace::monotonic_ns(),
                ));
            }
            Ok(())
        })?;
        self.wake();
        if let Some((lane, sequence, objects, ready_ns)) = approved {
            eprintln!(
                "s3_approved_probe pid={} lane={lane} sequence={sequence} objects={objects} ready_ns={ready_ns}",
                std::process::id()
            );
        }
        Ok(())
    }

    pub(super) fn prepare_publication(
        &self,
        log: &Log,
        pending: &VecDeque<Entry>,
        target: Target<'_>,
        encoded: &EncodedBlob,
        operation_id: OperationId,
    ) -> Result<PreparedPublication> {
        let dataset = encoded.dataset();
        let bytes = encoded.logical_bytes();
        let current = self.current(log, pending, target.hash, dataset, target.key)?;
        check_condition(target.condition, current.as_ref())?;
        let generation = current
            .map_or(0, |object| object.generation)
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("namespace generation exhausted".into()))?;
        let object = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: target.key.to_owned(),
                generation,
                receipt: PreparedReceipt {
                    dataset_id: dataset,
                    operation_id,
                    content_hash: encoded.content_hash(),
                    logical_bytes: bytes,
                },
            },
            target.metadata.to_vec(),
        )?;
        let descriptor = encode_descriptor(&object, encoded)?;
        let mutation = Entry::mutation(target.hash, &descriptor);
        Ok(PreparedPublication {
            object,
            descriptor,
            mutation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use volume::Limits;

    fn payload_bytes(sidecar: &Path) -> Result<u64> {
        let mut total = 0;
        for shard in ["0", "1"] {
            for file in std::fs::read_dir(sidecar.join(shard))? {
                let file = file?;
                if file.file_name().to_string_lossy().starts_with("payload-") {
                    total += file.metadata()?.len();
                }
            }
        }
        Ok(total)
    }

    #[test]
    fn inline_reused_object_survives_reopen_and_source_gc_without_appending_a_body() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pool.img");
        let paths = std::slice::from_ref(&path);
        let limits = Limits::default();
        let mut pool = crate::Pool::create_image(&path, 512 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let sidecar = pool.saved_journal_path()?;
        pool.enable_object_inline_reuse(false)?;
        let dataset = DatasetId(7);
        let mut bytes = vec![0; 1 << 20];
        blake3::Hasher::new()
            .update(b"canonical S3 fixture")
            .finalize_xof()
            .fill(&mut bytes);
        let objects = pool.user_objects();
        objects.put_object_bytes(dataset, "source", &bytes, ObjectCondition::Missing, &[])?;
        pool.checkpoint()?;
        assert_eq!(pool.s3_inline_reuse_metrics(), Some((0, 0)));
        let stored = payload_bytes(&sidecar)?;
        assert!(stored > bytes.len() as u64);
        let accepted = objects.put_object_bytes(
            dataset,
            "inline",
            &bytes,
            ObjectCondition::Missing,
            b"reused metadata",
        )?;
        assert_eq!(pool.s3_inline_reuse_metrics(), Some((1, 1)));
        assert_eq!(payload_bytes(&sidecar)?, stored);
        let mut output = Vec::new();
        objects.get_range(&accepted, 0, accepted.size, &mut output)?;
        assert_eq!(output, bytes);
        drop((objects, pool));

        let pool = crate::Pool::open(paths, limits.clone())?;
        let objects = pool.user_objects();
        assert_eq!(objects.head_object(dataset, "inline")?, accepted);
        pool.checkpoint()?;
        objects.delete_object(dataset, "source", ObjectCondition::Any)?;
        pool.drain(Duration::from_secs(2))?;
        crate::gc::collect(&pool, crate::gc::Options::default())?;
        drop((objects, pool));
        let pool = crate::Pool::open(paths, limits)?;
        let objects = pool.user_objects();
        assert!(matches!(
            objects.head_object(dataset, "source"),
            Err(Error::NotFound)
        ));
        assert_eq!(objects.head_object(dataset, "inline")?, accepted);
        output.clear();
        objects.get_range(&accepted, 0, accepted.size, &mut output)?;
        assert_eq!(output, bytes);
        Ok(())
    }
}
