use super::SmallObjects;
use crate::blob::EncodedBlob;
use metadata::NativeObjectTarget;
use model::{CachePadded, DatasetId, Error, ObjectCondition, ObjectInfo, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for small-object publication rendezvous.
use std::{
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};
use volume::budget::MemoryLease;

#[derive(Default)]
pub(super) struct Publications {
    active: CachePadded<AtomicUsize>,
    sequence: CachePadded<AtomicU64>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for small-object publication rendezvous.
    waiting: CachePadded<Mutex<Option<Waiting>>>,
}

pub(super) struct Active<'a>(&'a AtomicUsize);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Waiting {
    ticket: u64,
    dataset: DatasetId,
    key: String,
    metadata: Vec<u8>,
    encoded: EncodedBlob,
    // Sync rendezvous reply channel between concurrent pool PUT threads.
    #[allow(clippy::disallowed_types)]
    reply: mpsc::SyncSender<Publication>,
    _memory: MemoryLease,
}

impl Waiting {
    fn target(&self) -> NativeObjectTarget<'_> {
        NativeObjectTarget {
            dataset: self.dataset,
            key: &self.key,
            condition: ObjectCondition::Any,
            metadata: &self.metadata,
        }
    }
}

pub(super) enum Publication {
    Single(EncodedBlob),
    Done(Result<ObjectInfo>),
}

impl Publications {
    pub(super) fn enter(&self) -> Active<'_> {
        self.active.fetch_add(1, Ordering::AcqRel);
        Active(&self.active)
    }

    pub(super) fn publish(
        &self,
        service: &SmallObjects,
        target: NativeObjectTarget<'_>,
        encoded: EncodedBlob,
    ) -> Publication {
        if self.active.load(Ordering::Acquire) < 2 {
            return Publication::Single(encoded);
        }
        let Ok(mut waiting) = self.waiting.lock() else {
            return Publication::Done(Err(Error::OutcomeUnknown(
                "paired native object publication lock poisoned".into(),
            )));
        };
        if let Some(peer) = waiting.take() {
            drop(waiting);
            return service.publish_pair(peer, target, encoded);
        }
        if self.active.load(Ordering::Acquire) < 2 {
            return Publication::Single(encoded);
        }
        let Ok(memory) = service
            .blob
            .store()
            .reserve_memory(target.key.len() + target.metadata.len() + 1024)
        else {
            return Publication::Single(encoded);
        };
        let ticket = self.sequence.fetch_add(1, Ordering::Relaxed);
        // Sync rendezvous channel for paired native object publication on pool threads.
        #[allow(clippy::disallowed_methods)]
        let (reply, receiver) = mpsc::sync_channel(1);
        *waiting = Some(Waiting {
            ticket,
            dataset: target.dataset,
            key: target.key.to_owned(),
            metadata: target.metadata.to_vec(),
            encoded,
            reply,
            _memory: memory,
        });
        drop(waiting);

        // No Store writer is held while an already active PUT finishes encoding.
        match receiver.recv_timeout(Duration::from_millis(1)) {
            Ok(result) => result,
            Err(RecvTimeoutError::Disconnected) => Publication::Done(Err(missing_reply())),
            Err(RecvTimeoutError::Timeout) => {
                let Ok(mut waiting) = self.waiting.lock() else {
                    return Publication::Done(Err(Error::OutcomeUnknown(
                        "paired native object publication lock poisoned".into(),
                    )));
                };
                if waiting.as_ref().is_some_and(|peer| peer.ticket == ticket)
                    && let Some(peer) = waiting.take()
                {
                    return Publication::Single(peer.encoded);
                }
                drop(waiting);
                receiver
                    .recv()
                    .unwrap_or_else(|_| Publication::Done(Err(missing_reply())))
            }
        }
    }
}

fn missing_reply() -> Error {
    Error::OutcomeUnknown("paired native object publication did not return a decision".into())
}

#[cfg(test)]
mod tests;

impl SmallObjects {
    fn publish_pair(
        &self,
        peer: Waiting,
        target: NativeObjectTarget<'_>,
        encoded: EncodedBlob,
    ) -> Publication {
        if peer.dataset == target.dataset && peer.key == target.key {
            let _ = peer.reply.send(Publication::Single(peer.encoded));
            return Publication::Single(encoded);
        }
        let metadata = target.metadata;
        let result = self.metadata.commit_native_pair(
            self.blob.store().id(),
            [peer.target(), target],
            |tx| {
                let objects = [&peer.encoded, &encoded];
                let receipts =
                    tx.with_native(|raw| self.blob.prepare_many_encoded_in(raw, &objects))?;
                let receipts: [_; 2] = receipts.try_into().map_err(|_| {
                    Error::Corruption("native Blob returned an invalid pair receipt count".into())
                })?;
                for (object, receipt) in objects.into_iter().zip(&receipts) {
                    super::verify_receipt(object, receipt)?;
                }
                Ok(receipts)
            },
        );
        match result {
            Ok([first, second]) => {
                let _ = peer.reply.send(Publication::Done(ObjectInfo::from_blob(
                    first,
                    peer.metadata,
                )));
                Publication::Done(ObjectInfo::from_blob(second, metadata.to_vec()))
            }
            Err(Error::OutcomeUnknown(message)) => {
                let _ = peer.reply.send(Publication::Done(Err(Error::OutcomeUnknown(
                    message.clone(),
                ))));
                Publication::Done(Err(Error::OutcomeUnknown(message)))
            }
            Err(_) => {
                // The pair was rolled back before publication. Apply the normal per-object checks.
                let _ = peer.reply.send(Publication::Single(peer.encoded));
                Publication::Single(encoded)
            }
        }
    }
}
