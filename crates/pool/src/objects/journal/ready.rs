//! One active storage worker per journal shard, with up to two waiting verified bodies.
use super::{
    Journal, Log, corrupt,
    entry::{DESCRIPTOR_MEMORY, Entry, key_hash},
    publish::Target,
};
use crate::blob::EncodedBlob;
use contracts::puts::{PutWorker, VerifiedPut};
use model::{ChunkId, Error, ObjectCondition, ObjectInfo, Result};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, oneshot};
use volume::budget::MemoryLease;

pub(super) struct Ready {
    ticket: AtomicU64,
    turn: Arc<AsyncMutex<()>>,
    slots: Arc<Semaphore>,
    pending: Mutex<VecDeque<Waiting>>,
}

impl Default for Ready {
    fn default() -> Self {
        Self {
            ticket: AtomicU64::default(),
            turn: Arc::new(AsyncMutex::new(())),
            slots: Arc::new(Semaphore::new(2)),
            pending: Mutex::new(VecDeque::with_capacity(2)),
        }
    }
}

pub(super) struct Waiting {
    ticket: u64,
    pub(super) key: String,
    hash: [u8; 32],
    pub(super) encoded: EncodedBlob,
    pub(super) put: VerifiedPut,
    pub(super) reply: oneshot::Sender<Result<ObjectInfo>>,
    pub(super) slot: Option<OwnedSemaphorePermit>,
    _memory: MemoryLease,
}

impl Waiting {
    pub(super) fn target(&self) -> Target<'_> {
        Target {
            key: &self.key,
            condition: self.put.condition,
            metadata: &self.put.metadata,
            hash: self.hash,
        }
    }
}

impl Ready {
    pub(super) fn take_joinable(
        &self,
        hash: [u8; 32],
        content: Option<ChunkId>,
    ) -> Option<Waiting> {
        let mut pending = self.pending.lock().ok()?;
        let ready = pending.front().is_some_and(|put| {
            put.put.condition == ObjectCondition::Any
                && !put.reply.is_closed()
                && put.hash != hash
                && content.is_none_or(|hash| put.encoded.content_hash() == hash)
        });
        if ready { pending.pop_front() } else { None }
    }

    pub(super) fn put_back(&self, put: Waiting) {
        if !put.reply.is_closed()
            && let Ok(mut pending) = self.pending.lock()
        {
            pending.push_front(put);
        }
    }
}

pub(super) fn copy_publication_error(error: &Error) -> Error {
    match error {
        Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message.clone()),
        Error::Corruption(message) => Error::Corruption(message.clone()),
        _ => Error::Io(std::io::Error::other(error.to_string())),
    }
}

struct Registration<'a> {
    ready: &'a Ready,
    ticket: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let removed = {
            let Ok(mut pending) = self.ready.pending.lock() else {
                return;
            };
            pending
                .iter()
                .position(|put| put.ticket == self.ticket)
                .and_then(|index| pending.remove(index))
        };
        drop(removed);
    }
}

impl Journal {
    pub(super) async fn submit_put(
        self: Arc<Self>,
        key: String,
        encoded: EncodedBlob,
        put: VerifiedPut,
        worker: &dyn PutWorker,
    ) -> Result<ObjectInfo> {
        model::validate_application_metadata(&put.metadata)?;
        let hash = key_hash(encoded.dataset(), &key);
        let index = Self::index(hash);
        let ready = &self.logs[index].ready;
        let slot = ready
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| missing_reply())?;
        let memory = self
            .store
            .reserve_memory(key.capacity() + put.metadata.capacity() + 512)?;
        let (reply, mut response) = oneshot::channel();
        let ticket = ready.ticket.fetch_add(1, Ordering::Relaxed);
        ready
            .pending
            .lock()
            .map_err(|_| corrupt("shard PUT queue poisoned"))?
            .push_back(Waiting {
                ticket,
                key,
                hash,
                encoded,
                put,
                reply,
                slot: Some(slot),
                _memory: memory,
            });
        let _registration = Registration { ready, ticket };

        let turn = tokio::select! {
            biased;
            result = &mut response => return result.map_err(|_| missing_reply())?,
            turn = ready.turn.clone().lock_owned() => turn,
        };
        match response.try_recv() {
            Ok(result) => return result,
            Err(oneshot::error::TryRecvError::Closed) => return Err(missing_reply()),
            Err(oneshot::error::TryRecvError::Empty) => {}
        }

        // Take the batch after acquiring actual worker admission. A follower never occupies a worker.
        let journal = self.clone();
        worker
            .run(Box::new(move || {
                let _turn = turn;
                journal.publish_ready(index);
            }))
            .await?;
        response.await.map_err(|_| missing_reply())?
    }

    fn publish_ready(&self, index: usize) {
        let log = &self.logs[index];
        let limits = self.store.limits();
        let share = log.shard.is_segmented()
            && limits.max_write_operations >= 512
            && limits.max_write_bytes >= 4 * 1024 * 1024;
        let (first, second) = {
            let Ok(mut pending) = log.ready.pending.lock() else {
                return;
            };
            // Both slots must make progress even when their conditions prevent a shared record.
            (pending.pop_front(), pending.pop_front())
        };
        let refresh = |put: Option<Waiting>| {
            put.and_then(|mut put| {
                drop(put.slot.take());
                if put.reply.is_closed() {
                    return None;
                }
                match self.blob.refresh_journal_encoded(&mut put.encoded) {
                    Ok(()) => Some(put),
                    Err(error) => {
                        let _ = put.reply.send(Err(error));
                        None
                    }
                }
            })
        };
        let [first, second] = [refresh(first), refresh(second)];
        if let (Some(left), Some(right)) = (&first, &second)
            && share
            && left.put.condition == ObjectCondition::Any
            && right.put.condition == ObjectCondition::Any
        {
            let result = self.access().and_then(|_access| {
                self.publish_pair(
                    log,
                    [left.target(), right.target()],
                    [&left.encoded, &right.encoded],
                )
            });
            match result {
                Ok(Some([a, b])) => {
                    let _ = first.unwrap().reply.send(Ok(a));
                    let _ = second.unwrap().reply.send(Ok(b));
                    return;
                }
                Ok(None) | Err(Error::ResourceExhausted(_)) => {}
                Err(error) => {
                    let other = copy_publication_error(&error);
                    let _ = first.unwrap().reply.send(Err(other));
                    let _ = second.unwrap().reply.send(Err(error));
                    return;
                }
            }
        }
        let can_join = share && second.is_none();
        for put in [first, second].into_iter().flatten() {
            let started = self.trace.then(Instant::now);
            let result = self.publish_encoded(
                put.target(),
                &put.encoded,
                started,
                can_join.then_some(&log.ready),
            );
            let _ = put.reply.send(result);
        }
    }

    fn publish_pair(
        &self,
        log: &Log,
        targets: [Target<'_>; 2],
        encoded: [&EncodedBlob; 2],
    ) -> Result<Option<[ObjectInfo; 2]>> {
        let _publisher = log.publish()?;
        let pending = log.entries()?;
        if pending.len() > volume::journal::SLOTS as usize - 2 {
            return Ok(None);
        }
        let _memory = self.store.reserve_memory(2 * DESCRIPTOR_MEMORY)?;
        if targets[0].hash == targets[1].hash {
            return Ok(None);
        }
        let [left, right] = [
            self.prepare_publication(
                log,
                &pending,
                targets[0],
                encoded[0],
                model::OperationId(log.shard.next_operation_id_for_part(0)?),
            )?,
            self.prepare_publication(
                log,
                &pending,
                targets[1],
                encoded[1],
                model::OperationId(log.shard.next_operation_id_for_part(1)?),
            )?,
        ];
        drop(pending);
        if self.inline_reuse.load(Ordering::Relaxed)
            && let Some(mutation) = Entry::inline_pair_mutation([
                (targets[0].hash, &left.descriptor),
                (targets[1].hash, &right.descriptor),
            ])
        {
            let append = log.shard.append_proof_only()?;
            self.commit_publication(log, append, &mutation, None)?;
            if self.trace {
                eprintln!("s3_journal publication count=2 barriers=1 inline=1");
            }
            return Ok(Some([left.object, right.object]));
        }
        let first_bytes =
            left.descriptor.len() + encoded[0].payload_frames().map(<[u8]>::len).sum::<usize>();
        let mutation = Entry::pair(left.mutation, right.mutation, first_bytes as u32);
        let append = log.shard.append_frame_pair_with_proof([
            (&left.descriptor, encoded[0].payload_frames()),
            (&right.descriptor, encoded[1].payload_frames()),
        ])?;
        self.commit_publication(log, append, &mutation, None)?;
        if self.trace {
            eprintln!("s3_journal publication count=2 barriers=2");
        }
        Ok(Some([left.object, right.object]))
    }
}

fn missing_reply() -> Error {
    Error::OutcomeUnknown("shard PUT queue lost its decision".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::ObjectService;
    use std::{fs::OpenOptions, os::unix::fs::FileExt, path::Path};
    use volume::{Limits, PAGE_BYTES};

    fn attach(pool: &crate::Pool, path: &Path, create: bool) -> Result<Journal> {
        Journal::open(
            path,
            create,
            true,
            pool.raw_store(),
            pool.metadata(),
            pool.blob(),
            pool.objects(),
        )
    }

    struct PausedWorker {
        can_start: Semaphore,
        calls: AtomicU64,
    }

    impl PutWorker for PausedWorker {
        fn run(&self, work: contracts::puts::PutWork) -> contracts::puts::PutFuture<'_, ()> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let permit = self.can_start.acquire().await.unwrap();
                permit.forget();
                work();
                Ok(())
            })
        }
    }

    #[test]
    fn ready_reused_pair_publishes_one_proof_and_no_payload() -> Result<()> {
        reused_pair_publishes_one_proof_and_no_payload(false)
    }

    #[test]
    fn late_reused_pair_publishes_one_proof_and_no_payload() -> Result<()> {
        reused_pair_publishes_one_proof_and_no_payload(true)
    }

    fn reused_pair_publishes_one_proof_and_no_payload(late: bool) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pool");
        let sidecar = directory.path().join("journal");
        let limits = Limits::default();
        let pool = crate::Pool::create_image(&path, 128 << 20, limits.clone())?;
        let dataset = model::DatasetId(3);
        let journal = attach(&pool, &sidecar, true)?;
        let body = vec![5; 128 * 1024];
        journal.put(dataset, "seed", &body, ObjectCondition::Missing, &[])?;
        assert_eq!(journal.checkpoint_step()?, 1);
        journal.enable_inline_reuse(late)?;
        let keys: Vec<_> = (0..32)
            .map(|n| format!("reuse-{n}"))
            .filter(|key| Journal::index(key_hash(dataset, key)) == 0)
            .take(2)
            .collect();
        let targets = [
            Target::new(dataset, &keys[0], ObjectCondition::Any, b"left"),
            Target::new(dataset, &keys[1], ObjectCondition::Any, b"right"),
        ];
        let left = pool.blob().encode_small(dataset, &body)?;
        let right = pool.blob().encode_small(dataset, &body)?;
        let log = &journal.logs[0];
        let before = log.shard.committed_payload_tail();
        let pair = if late {
            let (reply, mut response) = oneshot::channel();
            log.ready.pending.lock().unwrap().push_back(Waiting {
                ticket: 0,
                key: keys[1].clone(),
                hash: targets[1].hash,
                encoded: right,
                put: VerifiedPut {
                    condition: ObjectCondition::Any,
                    metadata: b"right".to_vec(),
                    hold: Box::new(()),
                },
                reply,
                slot: Some(log.ready.slots.clone().try_acquire_owned().unwrap()),
                _memory: journal.store.reserve_memory(512)?,
            });
            [
                journal.publish_encoded(targets[0], &left, None, Some(&log.ready))?,
                response.try_recv().expect("late inline follower joined")?,
            ]
        } else {
            journal
                .publish_pair(log, targets, [&left, &right])?
                .unwrap()
        };
        assert_eq!(journal.inline_reuse_metrics(), (2, 1));
        assert_eq!(log.shard.committed_payload_tail(), before);
        drop((left, journal, pool));

        let pool = crate::Pool::open(&[path], limits)?;
        let journal = attach(&pool, &sidecar, false)?;
        assert_eq!(journal.checkpoint_step()?, 2);
        for accepted in pair {
            assert_eq!(
                pool.objects().head_object(dataset, &accepted.key)?,
                accepted
            );
            let mut output = Vec::new();
            pool.objects()
                .get_range(&accepted, 0, accepted.size, &mut output)?;
            assert_eq!(output, body);
        }
        Ok(())
    }

    #[tokio::test]
    async fn queued_publication_replays_both_children_and_cow_moves_both_shard_cuts() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let sidecar = dir.path().join("journal");
        let dataset = model::DatasetId(3);
        let keys: [Vec<String>; 2] = std::array::from_fn(|shard| {
            (0..32)
                .map(|n| n.to_string())
                .filter(|key| Journal::index(super::super::entry::key_hash(dataset, key)) == shard)
                .collect()
        });
        let pool = crate::Pool::create_image(&path, 512 << 20, Limits::default())?;
        let journal = Arc::new(attach(&pool, &sidecar, true)?);
        let worker = PausedWorker {
            can_start: Semaphore::new(0),
            calls: AtomicU64::new(0),
        };
        let prepare = |key: &str, bytes, metadata: &'static [u8]| -> Result<_> {
            Ok(journal.clone().submit_put(
                key.to_owned(),
                pool.blob().encode_small(dataset, bytes)?,
                VerifiedPut {
                    condition: ObjectCondition::Any,
                    metadata: metadata.to_vec(),
                    hold: Box::new(()),
                },
                &worker,
            ))
        };
        async fn park<T>(mut pending: std::pin::Pin<&mut impl Future<Output = T>>) {
            std::future::poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        let (first, second) = {
            let mut first = std::pin::pin!(prepare(&keys[0][0], b"first", b"one")?);
            park(first.as_mut()).await;
            let mut canceled = Box::pin(prepare(&keys[0][2], b"discard", b"cancel")?);
            park(canceled.as_mut()).await;
            drop(canceled);
            let mut second = std::pin::pin!(prepare(&keys[0][1], b"second", b"two")?);
            park(second.as_mut()).await;
            assert_eq!(worker.calls.load(Ordering::Relaxed), 1);
            worker.can_start.add_permits(1);
            tokio::try_join!(first, second)?
        };
        assert_eq!(worker.calls.load(Ordering::Relaxed), 1);
        let entries = journal.logs[0].entries()?;
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].approved.sequence(),
            entries[1].approved.sequence()
        );
        drop(entries);
        let late_log = &journal.logs[0];
        let (reply, mut response) = oneshot::channel();
        late_log.ready.pending.lock().unwrap().push_back(Waiting {
            ticket: u64::MAX,
            key: keys[0][4].clone(),
            hash: key_hash(dataset, &keys[0][4]),
            encoded: pool.blob().encode_small(dataset, b"late follower")?,
            put: VerifiedPut {
                condition: ObjectCondition::Any,
                metadata: Vec::new(),
                hold: Box::new(()),
            },
            reply,
            slot: Some(late_log.ready.slots.clone().try_acquire_owned().unwrap()),
            _memory: journal.store.reserve_memory(512)?,
        });
        let late_first = journal.publish_encoded(
            Target::new(dataset, &keys[0][3], ObjectCondition::Any, &[]),
            &pool.blob().encode_small(dataset, b"first append")?,
            None,
            Some(&late_log.ready),
        )?;
        let late_second = response
            .try_recv()
            .expect("follower joined after the first append")?;
        let entries = late_log.entries()?;
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[2].approved.sequence(), 2);
        assert_eq!(entries[3].approved.sequence(), 2);
        drop(entries);
        let third = journal.put(
            dataset,
            &keys[1][0],
            b"third",
            ObjectCondition::Missing,
            b"three",
        )?;
        assert!(matches!(
            pool.objects().head_object(dataset, &first.key),
            Err(Error::NotFound)
        ));
        drop(journal);
        drop(pool);

        // A torn duplicate certificate must recover the full paired record.
        let file = OpenOptions::new()
            .write(true)
            .open(sidecar.join("0").join("publication"))?;
        file.write_all_at(&[0; PAGE_BYTES], 2 * PAGE_BYTES as u64)?;
        file.write_all_at(&[0; PAGE_BYTES], 4 * PAGE_BYTES as u64)?;
        file.sync_all()?;
        drop(file);

        let pool = crate::Pool::open(&[path], Limits::default())?;
        let journal = attach(&pool, &sidecar, false)?;
        let generation = pool.raw_store().generation()?;
        assert_eq!(journal.checkpoint_step()?, 5);
        assert_eq!(pool.raw_store().generation()?, generation + 1);
        let service = pool.objects();
        for (object, expected) in [
            (first, b"first".as_slice()),
            (second, b"second"),
            (third, b"third"),
            (late_first, b"first append"),
            (late_second, b"late follower"),
        ] {
            assert_eq!(service.head_object(dataset, &object.key)?, object);
            let mut out = Vec::new();
            service.get_range(&object, 0, object.size, &mut out)?;
            assert_eq!(out, expected);
        }
        assert_eq!(journal.checkpoint_step()?, 0);
        assert!(matches!(
            service.head_object(dataset, &keys[0][2]),
            Err(Error::NotFound)
        ));
        Ok(())
    }
}
