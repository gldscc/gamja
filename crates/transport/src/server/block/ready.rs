//! Two admitted sector requests can share the worker that was already scheduled.
use super::{Encoder, Operation, ResponseBody, reply_error, work};
use bytes::Bytes;
use contracts::admission::Credit;
use contracts::block::{
    Access, BlockOwner, BufferedSectorWrite, ReadySectorPairing, ReadySectorWrite, SECTOR_BYTES,
    shared_approval_error,
};
use hyper::Response;
use model::{Error, Result, io::PairApproval};
use std::{
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

pub(in crate::server) struct ReadyLane {
    offered: Mutex<Option<Offered>>,
    peer_ready: Condvar,
    pairing: ReadySectorPairing,
}

struct Offered {
    access: Access,
    offset: u64,
    first: Option<Job>,
    second: Option<Job>,
}

struct Batch {
    first: Job,
    second: Option<Job>,
}

struct Job {
    bytes: Vec<u8>,
    work: work::PreparedMessage,
    access: Access,
    offset: u64,
    reply: oneshot::Sender<Result<()>>,
}

impl Job {
    fn mark_ready(&self, dispatched: bool) {
        if let Some(trace) = self.work.trace()
            && self.bytes[self.bytes.len() - SECTOR_BYTES..]
                .iter()
                .any(|&byte| byte != 0)
        {
            trace.mark_block_ready(dispatched);
        }
    }
}

impl ReadyLane {
    pub(super) fn accepts_plain_write(&self) -> bool {
        self.pairing == ReadySectorPairing::AtWriter
    }

    pub(in crate::server) fn new(pairing: ReadySectorPairing) -> Self {
        Self {
            offered: Mutex::new(None),
            peer_ready: Condvar::new(),
            pairing,
        }
    }

    pub(super) async fn submit(
        self: &Arc<Self>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
        work: work::PreparedMessage,
        bytes: Vec<u8>,
        (access, offset): (Access, u64),
        execution: Option<work::ExecutionTicket>,
    ) -> Response<ResponseBody> {
        let trace = work.trace().cloned();
        if let Some(trace) = &trace {
            trace.set_operation(Operation::Write);
        }
        let (send, reply) = oneshot::channel();
        let job = Job {
            work,
            bytes,
            access,
            offset,
            reply: send,
        };
        self.schedule(job, owner, checkpoint, execution);
        let outcome = reply.await.unwrap_or_else(|_| {
            Err(Error::OutcomeUnknown(
                "Block approval worker ended without a result".into(),
            ))
        });
        let response = match outcome {
            Ok(()) => super::super::response(200, Bytes::from_static(&Encoder::EMPTY_SUCCESS)),
            Err(error) => reply_error(error),
        };
        work::observed_reply(response, trace.as_ref())
    }

    fn schedule(
        self: &Arc<Self>,
        job: Job,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
        execution: Option<work::ExecutionTicket>,
    ) {
        let mut slot = self.offered.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(batch) = slot.as_mut() {
            if batch.second.is_none()
                && ((batch.access == job.access && batch.offset != job.offset)
                    || (matches!(
                        self.pairing,
                        ReadySectorPairing::AtDispatch { cross_volume: true }
                    ) && batch.access.shard == job.access.shard
                        && batch.access.volume != job.access.volume))
            {
                job.mark_ready(false);
                batch.second = Some(job);
                drop(slot);
                if matches!(self.pairing, ReadySectorPairing::AtDispatch { .. }) {
                    self.peer_ready.notify_one();
                }
                return;
            }
            job.mark_ready(true);
            drop(slot);
            dispatch(execution, move |credit| {
                Batch {
                    first: job,
                    second: None,
                }
                .execute(credit, owner, checkpoint)
            });
        } else {
            job.mark_ready(false);
            *slot = Some(Offered {
                access: job.access,
                offset: job.offset,
                first: None,
                second: None,
            });
            if self.pairing == ReadySectorPairing::AtWriter {
                debug_assert!(execution.is_none());
                let offer = WriterOffer(Some(self.clone()));
                drop(slot);
                tokio::task::spawn_blocking(move || {
                    run_writer_offer(job, offer, owner, checkpoint)
                });
                return;
            }
            slot.as_mut().unwrap().first = Some(job);
            drop(slot);
            let lane = self.clone();
            dispatch(execution, move |credit| {
                let mut slot = lane.offered.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(trace) = slot
                    .as_ref()
                    .and_then(|batch| batch.first.as_ref())
                    .and_then(|job| job.work.trace())
                {
                    trace.mark_block_peer_check();
                }
                // A peer can save an execution credit only in shared mode.
                if matches!(&credit, Ok(Some(_))) {
                    slot = lane
                        .peer_ready
                        .wait_timeout_while(slot, Duration::from_micros(50), |slot| {
                            slot.as_ref().is_some_and(|batch| batch.second.is_none())
                        })
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                let offer = slot
                    .take()
                    .expect("scheduled Block offer belongs to this worker");
                let batch = Batch {
                    first: offer.first.expect("dispatch offer has a leader"),
                    second: offer.second,
                };
                if let Some(trace) = batch.first.work.trace() {
                    trace.mark_block_claimed();
                    if let Some(trace) = batch.second.as_ref().and_then(|job| job.work.trace()) {
                        trace.mark_block_claimed();
                    }
                }
                drop(slot);
                batch.execute(credit, owner, checkpoint);
            });
        }
    }
}

struct WriterOffer(Option<Arc<ReadyLane>>);

impl WriterOffer {
    fn take(&mut self) -> Option<Job> {
        let lane = self.0.take()?;
        let offer = lane
            .offered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        offer.and_then(|offer| offer.second)
    }
}

impl Drop for WriterOffer {
    fn drop(&mut self) {
        let _ = self.take();
    }
}

fn run_writer_offer(
    job: Job,
    mut offer: WriterOffer,
    owner: Arc<dyn BlockOwner>,
    checkpoint: Option<Arc<Notify>>,
) {
    let (write, mut work, reply) = take_sector(job);
    let trace = work.trace().cloned();
    let mut follower = None;
    let (result, peer_result) = work.execute(|| {
        owner.write_and_claim_ready_peer(write, &mut || {
            let peer = offer.take();
            if let Some(trace) = &trace {
                trace.mark_block_claimed();
            }
            let (write, mut peer_work, peer_reply) = take_sector(peer?);
            if let Some(trace) = peer_work.trace() {
                trace.mark_block_claimed();
            }
            peer_work.observe_worker_start();
            follower = Some((peer_work, peer_reply));
            Some(write)
        })
    });
    drop(work);
    let follower = follower.map(|(work, reply)| {
        work.observe_worker_done();
        drop(work);
        (
            reply,
            peer_result.unwrap_or_else(|| {
                Err(Error::OutcomeUnknown(
                    "Block writer did not report the peer result".into(),
                ))
            }),
        )
    });
    if let Some(checkpoint) = checkpoint
        && owner.background_checkpoint_due()
    {
        checkpoint.notify_one();
    }
    if let Some((reply, result)) = follower {
        let _ = reply.send(result);
    }
    let _ = reply.send(result);
}

fn take_sector(
    job: Job,
) -> (
    BufferedSectorWrite,
    work::PreparedMessage,
    oneshot::Sender<Result<()>>,
) {
    let at = job.bytes.len() - SECTOR_BYTES;
    (
        BufferedSectorWrite {
            access: job.access,
            offset: job.offset,
            body: Bytes::from(job.bytes).slice(at..),
        },
        job.work,
        job.reply,
    )
}

fn dispatch(
    execution: Option<work::ExecutionTicket>,
    task: impl FnOnce(Result<Option<Credit>>) + Send + 'static,
) {
    if let Some(ticket) = execution {
        tokio::spawn(async move {
            let credit = ticket.acquire().await.map(Some);
            tokio::task::spawn_blocking(move || task(credit));
        });
    } else {
        tokio::task::spawn_blocking(move || task(Ok(None)));
    }
}

impl Batch {
    fn execute(
        mut self,
        credit: Result<Option<Credit>>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
    ) {
        let credit = match credit {
            Ok(credit) => credit,
            Err(error) => {
                if let Some(peer) = self.second {
                    let _ = peer.reply.send(Err(shared_approval_error(&error)));
                }
                let _ = self.first.reply.send(Err(error));
                return;
            }
        };
        if credit.is_some() {
            if self.second.as_ref().is_some_and(|job| job.work.expired()) {
                let peer = self.second.take().unwrap();
                let _ = peer.reply.send(Err(Error::ResourceExhausted(
                    "Block request deadline elapsed while waiting for execution".into(),
                )));
            } else if let Some(trace) = self.second.as_ref().and_then(|job| job.work.trace()) {
                trace.mark(model::io::trace::Stage::Admitted);
            }
        }
        self.run(credit, owner, checkpoint);
    }

    fn run(
        self,
        credit: Option<Credit>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
    ) {
        let Job {
            work: mut first,
            bytes,
            access,
            offset,
            reply,
        } = self.first;
        let mut reply = Some(reply);
        let data = &bytes[bytes.len() - SECTOR_BYTES..];
        let (outcome, follower) = if let Some(Job {
            work: mut second,
            bytes,
            access: peer_access,
            offset: peer_at,
            reply: peer,
        }) = self.second
        {
            let peer_data = &bytes[bytes.len() - SECTOR_BYTES..];
            // Attribute shared device I/O to the leader, and retain both work permits.
            let paired = second.execute(|| {
                first.execute(|| {
                    owner.try_write_ready_pair(
                        [
                            ReadySectorWrite {
                                access,
                                offset,
                                bytes: data,
                            },
                            ReadySectorWrite {
                                access: peer_access,
                                offset: peer_at,
                                bytes: peer_data,
                            },
                        ],
                        &mut || {
                            if let Some(reply) = reply.take() {
                                let _ = reply.send(Ok(()));
                            }
                        },
                    )
                })
            });
            let (a, b) = match paired {
                Ok(PairApproval::BothApproved) => (Ok(()), Ok(())),
                Ok(PairApproval::Declined) => (
                    first.execute(|| owner.write_and_flush(access, offset, data)),
                    second.execute(|| owner.write_and_flush(peer_access, peer_at, peer_data)),
                ),
                Ok(PairApproval::FirstApproved { second_error }) => (Ok(()), Err(second_error)),
                Err(error) => {
                    let follower = shared_approval_error(&error);
                    (Err(error), Err(follower))
                }
            };
            drop(bytes);
            drop(second);
            (a, Some((peer, b)))
        } else {
            (
                first.execute(|| owner.write_and_flush(access, offset, data)),
                None,
            )
        };
        drop(bytes);
        drop(first);
        drop(credit);
        if let Some(checkpoint) = checkpoint
            && owner.background_checkpoint_due()
        {
            checkpoint.notify_one();
        }
        if let Some((peer, result)) = follower {
            let _ = peer.send(result);
        }
        if let Some(reply) = reply {
            let _ = reply.send(outcome);
        }
    }
}

#[cfg(test)]
mod tests;
